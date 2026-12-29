//! Recorded web pages.
//!
//! An archive holds every request a set of sites made while they loaded,
//! with the response exactly as the origin sent it: status, headers and the
//! body bytes still compressed as they crossed the wire, so a replayed page
//! moves the same number of bytes as the real one. It also fixes the seed
//! and clock origin that the replay script hands the page, so scripts that
//! build URLs from `Math.random` or `Date.now` ask for the same URLs again.
//!
//! The file is a magic line, a block of metadata, the exchanges, and a
//! SHA3-512 trailer over everything before it, so a damaged or edited
//! archive is refused before a single page is served from it. Every run
//! records the archive's hash in its ledger.

use crate::wire::{Headers, Reader, Writer, MAX_REQUEST_BODY, MAX_RESPONSE_BODY, MAX_URL};
use caltrop_core::hash::sha3_512;
use caltrop_core::ledger::{escape, to_hex, unescape};
use std::collections::HashMap;

const MAGIC: &[u8] = b"CALTROP-ARCHIVE 1\n";
const MAX_EXCHANGES: usize = 200_000;
const MAX_META: usize = 1024 * 1024;

/// One request and the response it got.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exchange {
    pub method: String,
    pub url: String,
    pub request_headers: Headers,
    pub request_body: Vec<u8>,
    pub status: u16,
    pub headers: Headers,
    pub body: Vec<u8>,
}

/// What the archive is and how it was made.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Meta {
    /// The pages recorded, in the order given.
    pub sites: Vec<String>,
    pub recorded_unix_ms: u64,
    /// The browser that recorded them.
    pub browser: String,
    /// Seed for the page's `Math.random`.
    pub seed: u32,
    /// Where the page's `Date` starts, in Unix milliseconds.
    pub clock_ms: u64,
    pub tool: String,
}

/// A loaded archive with its lookup tables.
#[derive(Debug, Default)]
pub struct Archive {
    pub meta: Meta,
    pub exchanges: Vec<Exchange>,
    exact: HashMap<(String, String), Vec<usize>>,
    by_path: HashMap<(String, String), Vec<usize>>,
    /// SHA3-512 of the file it was read from, in hex.
    pub digest: String,
}

/// How a request was answered.
#[derive(Debug, PartialEq, Eq)]
pub enum Found<'a> {
    Exact(&'a Exchange),
    /// Same method, origin and path, different query: the closest recorded
    /// query by shared parameters.
    Fuzzy(&'a Exchange),
    Miss,
}

/// The URL without its query or fragment.
pub fn without_query(url: &str) -> &str {
    let end = url.find(['?', '#']).unwrap_or(url.len());
    &url[..end]
}

fn query_pairs(url: &str) -> Vec<&str> {
    let Some(q) = url
        .split('#')
        .next()
        .and_then(|u| u.split_once('?'))
        .map(|(_, q)| q)
    else {
        return Vec::new();
    };
    q.split('&').filter(|p| !p.is_empty()).collect()
}

/// The `scheme://host[:port]` of a URL.
pub fn origin(url: &str) -> Option<&str> {
    let after = url.find("://")? + 3;
    let end = url[after..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |i| after + i);
    Some(&url[..end])
}

impl Meta {
    fn encode(&self) -> String {
        let mut s = String::new();
        for site in &self.sites {
            s.push_str(&format!("site\t{}\n", escape(site)));
        }
        s.push_str(&format!("recorded_unix_ms\t{}\n", self.recorded_unix_ms));
        s.push_str(&format!("browser\t{}\n", escape(&self.browser)));
        s.push_str(&format!("seed\t{}\n", self.seed));
        s.push_str(&format!("clock_ms\t{}\n", self.clock_ms));
        s.push_str(&format!("tool\t{}\n", escape(&self.tool)));
        s
    }

    fn decode(text: &str) -> Result<Meta, String> {
        let mut m = Meta::default();
        for line in text.lines() {
            let (k, v) = line
                .split_once('\t')
                .ok_or("archive metadata line without a tab")?;
            let v = unescape(v).map_err(|e| e.to_string())?;
            let num = || {
                v.parse::<u64>()
                    .map_err(|_| format!("archive metadata {k} is not a number"))
            };
            match k {
                "site" => m.sites.push(v.clone()),
                "recorded_unix_ms" => m.recorded_unix_ms = num()?,
                "browser" => m.browser = v.clone(),
                "seed" => m.seed = num()? as u32,
                "clock_ms" => m.clock_ms = num()?,
                "tool" => m.tool = v.clone(),
                _ => return Err(format!("unknown archive metadata {k}")),
            }
        }
        if m.sites.is_empty() {
            return Err("the archive lists no sites".into());
        }
        Ok(m)
    }
}

impl Archive {
    pub fn new(meta: Meta, exchanges: Vec<Exchange>) -> Archive {
        let mut a = Archive {
            meta,
            exchanges,
            ..Archive::default()
        };
        a.index();
        a
    }

    fn index(&mut self) {
        self.exact.clear();
        self.by_path.clear();
        for (i, e) in self.exchanges.iter().enumerate() {
            self.exact
                .entry((e.method.clone(), e.url.clone()))
                .or_default()
                .push(i);
            self.by_path
                .entry((e.method.clone(), without_query(&e.url).to_string()))
                .or_default()
                .push(i);
        }
    }

    /// Looks a request up: the exact URL first, then the same path with
    /// the most query parameters in common, so a URL that carries a
    /// timestamp or a random token still finds its recording.
    pub fn find(&self, method: &str, url: &str) -> Found<'_> {
        if let Some(i) = self
            .exact
            .get(&(method.to_string(), url.to_string()))
            .and_then(|v| v.first())
        {
            return Found::Exact(&self.exchanges[*i]);
        }
        let Some(candidates) = self
            .by_path
            .get(&(method.to_string(), without_query(url).to_string()))
        else {
            return Found::Miss;
        };
        let want = query_pairs(url);
        let best = candidates.iter().max_by_key(|i| {
            let have = query_pairs(&self.exchanges[**i].url);
            let shared = want.iter().filter(|p| have.contains(p)).count();
            // More shared parameters first, then the earliest recorded.
            (shared, usize::MAX - **i)
        });
        best.map_or(Found::Miss, |i| Found::Fuzzy(&self.exchanges[*i]))
    }

    /// Distinct origins in the archive, for reports.
    pub fn origins(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .exchanges
            .iter()
            .filter_map(|e| origin(&e.url).map(str::to_string))
            .collect();
        v.sort();
        v.dedup();
        v
    }

    /// Response body bytes in the archive.
    pub fn body_bytes(&self) -> u64 {
        self.exchanges.iter().map(|e| e.body.len() as u64).sum()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.0.extend_from_slice(MAGIC);
        w.long(self.meta.encode().as_bytes());
        w.u32(self.exchanges.len() as u32);
        for e in &self.exchanges {
            let mut r = Writer::default();
            r.short(e.method.as_bytes());
            r.long(e.url.as_bytes());
            r.headers(&e.request_headers);
            r.long(&e.request_body);
            r.u16(e.status);
            r.headers(&e.headers);
            r.long(&e.body);
            w.long(&r.0);
        }
        let digest = sha3_512(&[&w.0]);
        w.0.extend_from_slice(&digest);
        w.0
    }

    pub fn decode(bytes: &[u8]) -> Result<Archive, String> {
        if bytes.len() < MAGIC.len() + 64 || !bytes.starts_with(MAGIC) {
            return Err("not a Caltrop archive".into());
        }
        let (body, trailer) = bytes.split_at(bytes.len() - 64);
        if sha3_512(&[body]) != trailer {
            return Err(
                "the archive's SHA3-512 trailer does not match; the file is damaged or was edited"
                    .into(),
            );
        }
        let mut r = Reader::new(&body[MAGIC.len()..]);
        let meta = Meta::decode(
            &String::from_utf8(r.long(MAX_META)?.to_vec()).map_err(|_| "metadata is not UTF-8")?,
        )?;
        let n = r.u32()? as usize;
        if n > MAX_EXCHANGES {
            return Err(format!("{n} exchanges is over the limit"));
        }
        let mut exchanges = Vec::with_capacity(n);
        for _ in 0..n {
            let rec = r.long(MAX_RESPONSE_BODY + MAX_REQUEST_BODY + 4 * 1024 * 1024)?;
            let mut e = Reader::new(rec);
            let x = Exchange {
                method: e.text(32)?,
                url: e.long_text(MAX_URL)?,
                request_headers: e.headers()?,
                request_body: e.long(MAX_REQUEST_BODY)?.to_vec(),
                status: e.u16()?,
                headers: e.headers()?,
                body: e.long(MAX_RESPONSE_BODY)?.to_vec(),
            };
            if !e.done() || origin(&x.url).is_none() {
                return Err("a damaged exchange".into());
            }
            exchanges.push(x);
        }
        if !r.done() {
            return Err("bytes after the last exchange".into());
        }
        let mut a = Archive::new(meta, exchanges);
        a.digest = to_hex(trailer);
        Ok(a)
    }

    pub fn read(path: &std::path::Path) -> Result<Archive, String> {
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Archive::decode(&bytes).map_err(|e| format!("{}: {e}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(url: &str, body: &str) -> Exchange {
        Exchange {
            method: "GET".into(),
            url: url.into(),
            request_headers: vec![("accept".into(), b"*/*".to_vec())],
            request_body: vec![],
            status: 200,
            headers: vec![("content-type".into(), b"text/plain".to_vec())],
            body: body.as_bytes().to_vec(),
        }
    }

    fn sample() -> Archive {
        Archive::new(
            Meta {
                sites: vec!["https://www.example.test/".into()],
                recorded_unix_ms: 1,
                browser: "Chrome/1".into(),
                seed: 7,
                clock_ms: 1_797_000_000_000,
                tool: "test".into(),
            },
            vec![
                ex("https://www.example.test/", "home"),
                ex("https://cdn.example.test/a.js?v=1&t=100", "a1"),
                ex("https://cdn.example.test/a.js?v=2&t=100", "a2"),
            ],
        )
    }

    #[test]
    fn lookups_prefer_exact_then_the_closest_query() {
        let a = sample();
        assert!(
            matches!(a.find("GET", "https://www.example.test/"), Found::Exact(e) if e.body == b"home")
        );
        assert!(
            matches!(a.find("GET", "https://cdn.example.test/a.js?v=2&t=999"), Found::Fuzzy(e) if e.body == b"a2")
        );
        assert!(
            matches!(a.find("GET", "https://cdn.example.test/a.js"), Found::Fuzzy(e) if e.body == b"a1")
        );
        assert_eq!(a.find("POST", "https://www.example.test/"), Found::Miss);
        assert_eq!(a.find("GET", "https://www.example.test/other"), Found::Miss);
        assert_eq!(
            a.origins(),
            vec!["https://cdn.example.test", "https://www.example.test"]
        );
    }

    #[test]
    fn archives_round_trip_and_refuse_edits() {
        let a = sample();
        let bytes = a.encode();
        let b = Archive::decode(&bytes).unwrap();
        assert_eq!(b.meta, a.meta);
        assert_eq!(b.exchanges, a.exchanges);
        assert_eq!(b.digest.len(), 128);
        let mut edited = bytes;
        let i = edited.len() - 70;
        edited[i] ^= 1;
        assert!(Archive::decode(&edited).unwrap_err().contains("trailer"));
        assert!(Archive::decode(b"hello").is_err());
    }

    #[test]
    fn origins_and_queries_are_cut_correctly() {
        assert_eq!(
            origin("https://a.test:8443/x?y"),
            Some("https://a.test:8443")
        );
        assert_eq!(origin("https://a.test"), Some("https://a.test"));
        assert_eq!(origin("nonsense"), None);
        assert_eq!(without_query("https://a.test/p?q=1#f"), "https://a.test/p");
        assert_eq!(
            query_pairs("https://a.test/p?q=1&&r=2#x=3"),
            vec!["q=1", "r=2"]
        );
    }
}
