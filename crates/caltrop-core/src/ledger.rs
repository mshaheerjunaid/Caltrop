//! A tamper-evident, append-only record of what happened during a run.
//!
//! Every entry commits to the entry before it through SHA3-512, so editing,
//! dropping, inserting or reordering any line changes every hash after it.
//! A run closes with a seal: a signature over the entry count and the final
//! hash, made with a key whose public half is published next to the results.
//! Every measurement and every alarm goes through a ledger, so a reader of
//! the paper can check that a number in a table is the one the run recorded.
//!
//! The file format is one tab-separated line per entry, with every free-text
//! field escaped so that no value can forge a separator:
//!
//! ```text
//! seq <TAB> unix_ms <TAB> kind <TAB> data <TAB> prev_hash <TAB> hash
//! seal <TAB> alg <TAB> public_key <TAB> count <TAB> head <TAB> signature
//! ```
//!
//! There is one way to write each entry, and a reader accepts no other, so
//! a change that leaves an entry's meaning alone is found as well.

use crate::alg::{self, SigAlg, SigKeyPair};
use crate::codec::Writer;
use crate::error::{Error, Result};
use crate::hash::{sha3_512, Hash, HASH_LEN};

const DOMAIN: &[u8] = b"caltrop ledger v1";
const SEAL_DOMAIN: &[u8] = b"caltrop ledger seal v1";

/// Hash every ledger starts from.
pub fn genesis() -> Hash {
    sha3_512(&[DOMAIN, b" genesis".as_slice()])
}

/// One recorded event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub seq: u64,
    pub unix_ms: u64,
    pub kind: String,
    pub data: String,
    pub prev: Hash,
    pub hash: Hash,
}

fn entry_hash(prev: &Hash, seq: u64, unix_ms: u64, kind: &str, data: &str) -> Hash {
    let mut w = Writer::new();
    w.raw(prev)
        .raw(&seq.to_be_bytes())
        .raw(&unix_ms.to_be_bytes())
        .vec16(kind.as_bytes())
        .vec24(data.as_bytes());
    sha3_512(&[DOMAIN, w.as_bytes()])
}

fn check_kind(kind: &str) -> Result<()> {
    let ok = !kind.is_empty()
        && kind.len() <= 64
        && kind.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    if ok {
        Ok(())
    } else {
        Err(Error::Decode("ledger entry kind"))
    }
}

/// Escapes a value so it contains no tab, newline or control character.
pub fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn unescape(value: &str) -> Result<String> {
    let mut out = String::with_capacity(value.len());
    let mut it = value.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('\\') => out.push('\\'),
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('u') => {
                if it.next() != Some('{') {
                    return Err(Error::Decode("ledger escape"));
                }
                let mut hex = String::new();
                for d in it.by_ref() {
                    if d == '}' {
                        break;
                    }
                    hex.push(d);
                }
                let code =
                    u32::from_str_radix(&hex, 16).map_err(|_| Error::Decode("ledger escape"))?;
                out.push(char::from_u32(code).ok_or(Error::Decode("ledger escape"))?);
            }
            _ => return Err(Error::Decode("ledger escape")),
        }
    }
    Ok(out)
}

pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    s
}

/// Reads what [`to_hex`] writes: pairs of lowercase digits and nothing else.
pub fn from_hex(s: &str) -> Result<Vec<u8>> {
    let digit = |b: u8| match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(Error::Decode("hex digit")),
    };
    if !s.len().is_multiple_of(2) {
        return Err(Error::Decode("hex length"));
    }
    s.as_bytes()
        .chunks(2)
        .map(|p| Ok(digit(p[0])? << 4 | digit(p[1])?))
        .collect()
}

/// A whole number exactly as [`Ledger::to_text`] writes it.
fn number(s: &str, what: &'static str) -> Result<u64> {
    match s.parse::<u64>() {
        Ok(n) if n.to_string() == s => Ok(n),
        _ => Err(Error::Decode(what)),
    }
}

fn hash_from_hex(s: &str) -> Result<Hash> {
    let v = from_hex(s)?;
    if v.len() != HASH_LEN {
        return Err(Error::Decode("hash length"));
    }
    let mut h = [0u8; HASH_LEN];
    h.copy_from_slice(&v);
    Ok(h)
}

/// The signature that closes a ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seal {
    pub alg: SigAlg,
    pub public: Vec<u8>,
    pub count: u64,
    pub head: Hash,
    pub signature: Vec<u8>,
}

fn seal_message(count: u64, head: &Hash) -> Vec<u8> {
    let mut m = SEAL_DOMAIN.to_vec();
    m.extend_from_slice(&count.to_be_bytes());
    m.extend_from_slice(head);
    m
}

/// An append-only chain of entries.
#[derive(Clone, Debug)]
pub struct Ledger {
    entries: Vec<Entry>,
    head: Hash,
}

impl Default for Ledger {
    fn default() -> Self {
        Ledger::new()
    }
}

impl Ledger {
    pub fn new() -> Ledger {
        Ledger {
            entries: Vec::new(),
            head: genesis(),
        }
    }

    /// Appends an event. `kind` is a short dotted tag such as
    /// `alarm.critical` or `bench.handshake`; `data` is free text.
    pub fn append(&mut self, unix_ms: u64, kind: &str, data: &str) -> Result<&Entry> {
        check_kind(kind)?;
        let seq = self.entries.len() as u64;
        let hash = entry_hash(&self.head, seq, unix_ms, kind, data);
        self.entries.push(Entry {
            seq,
            unix_ms,
            kind: kind.to_string(),
            data: data.to_string(),
            prev: self.head,
            hash,
        });
        self.head = hash;
        Ok(self.entries.last().expect("just pushed"))
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn head(&self) -> Hash {
        self.head
    }

    /// Signs the current head and count.
    pub fn seal(&self, key: &SigKeyPair) -> Result<Seal> {
        let count = self.entries.len() as u64;
        Ok(Seal {
            alg: key.alg,
            public: key.public.clone(),
            count,
            head: self.head,
            signature: alg::sign(&key.secret, &seal_message(count, &self.head))?,
        })
    }

    /// The ledger as text, optionally closed by `seal`.
    pub fn to_text(&self, seal: Option<&Seal>) -> String {
        let mut out = String::new();
        for e in &self.entries {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\n",
                e.seq,
                e.unix_ms,
                e.kind,
                escape(&e.data),
                to_hex(&e.prev),
                to_hex(&e.hash)
            ));
        }
        if let Some(s) = seal {
            out.push_str(&format!(
                "seal\t{:04x}\t{}\t{}\t{}\t{}\n",
                s.alg.code(),
                to_hex(&s.public),
                s.count,
                to_hex(&s.head),
                to_hex(&s.signature)
            ));
        }
        out
    }
}

/// What a successful verification established.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub entries: Vec<Entry>,
    pub head: Hash,
    pub seal: Option<Seal>,
}

/// Recomputes the chain of a ledger file and checks its seal. When
/// `trusted` is given, the seal must be by exactly that key, so a forger who
/// rewrites the file and re-seals it under a key of their own is caught.
pub fn verify_text(text: &str, trusted: Option<(SigAlg, &[u8])>) -> Result<Verified> {
    let mut head = genesis();
    let mut entries = Vec::new();
    let mut seal = None;
    for line in text.lines() {
        if seal.is_some() {
            return Err(Error::Decode("ledger content after the seal"));
        }
        let f: Vec<&str> = line.split('\t').collect();
        if f.first() == Some(&"seal") {
            if f.len() != 6 {
                return Err(Error::Decode("ledger seal fields"));
            }
            let code = match from_hex(f[1])?.as_slice() {
                [hi, lo] => u16::from_be_bytes([*hi, *lo]),
                _ => return Err(Error::Decode("seal algorithm")),
            };
            let alg = SigAlg::from_code(code).ok_or(Error::UnknownAlgorithm(code))?;
            let public = from_hex(f[2])?;
            let count = number(f[3], "seal count")?;
            let sealed_head = hash_from_hex(f[4])?;
            let signature = from_hex(f[5])?;
            if count != entries.len() as u64 || sealed_head != head {
                return Err(Error::Integrity("the seal does not match the entries"));
            }
            if let Some((talg, tkey)) = trusted {
                if talg != alg || tkey != public.as_slice() {
                    return Err(Error::Integrity("the seal is by another key"));
                }
            }
            alg::verify(
                alg,
                &public,
                &seal_message(count, &head),
                &signature,
                "ledger seal",
            )?;
            seal = Some(Seal {
                alg,
                public,
                count,
                head,
                signature,
            });
            continue;
        }
        if f.len() != 6 {
            return Err(Error::Decode("ledger entry fields"));
        }
        let seq = number(f[0], "ledger sequence")?;
        let unix_ms = number(f[1], "ledger time")?;
        check_kind(f[2])?;
        let data = unescape(f[3])?;
        if escape(&data) != f[3] {
            return Err(Error::Decode("ledger escape"));
        }
        let prev = hash_from_hex(f[4])?;
        let hash = hash_from_hex(f[5])?;
        if seq != entries.len() as u64 {
            return Err(Error::Integrity("the entries are out of sequence"));
        }
        if prev != head {
            return Err(Error::Integrity(
                "an entry does not follow the one before it",
            ));
        }
        if entry_hash(&prev, seq, unix_ms, f[2], &data) != hash {
            return Err(Error::Integrity("an entry was altered"));
        }
        head = hash;
        entries.push(Entry {
            seq,
            unix_ms,
            kind: f[2].to_string(),
            data,
            prev,
            hash,
        });
    }
    if trusted.is_some() && seal.is_none() {
        return Err(Error::Integrity("there is no seal"));
    }
    Ok(Verified {
        entries,
        head,
        seal,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    fn sample() -> (Ledger, SigKeyPair) {
        let mut rng = rand::rngs::StdRng::seed_from_u64(3);
        let key = alg::sig_keygen(SigAlg::MlDsa87, &mut rng);
        let mut l = Ledger::new();
        l.append(1, "run.start", "vantage=Al-Khobar, Saudi Arabia")
            .unwrap();
        l.append(2, "bench.handshake", "tier=4\tms=12.5").unwrap();
        l.append(
            3,
            "alarm.critical",
            "downgrade below the diversity pin\nline two",
        )
        .unwrap();
        (l, key)
    }

    #[test]
    fn a_sealed_ledger_verifies_and_round_trips() {
        let (l, key) = sample();
        let seal = l.seal(&key).unwrap();
        let text = l.to_text(Some(&seal));
        let v = verify_text(&text, Some((key.alg, &key.public))).unwrap();
        assert_eq!(v.entries, l.entries());
        assert_eq!(v.head, l.head());
        assert_eq!(v.entries[1].data, "tier=4\tms=12.5");
        assert_eq!(text.lines().count(), 4);
    }

    #[test]
    fn every_kind_of_tampering_is_caught() {
        let (l, key) = sample();
        let text = l.to_text(Some(&l.seal(&key).unwrap()));
        let trusted = Some((key.alg, key.public.as_slice()));
        let lines: Vec<&str> = text.lines().collect();

        let edited = text.replace("Al-Khobar", "Karachi");
        assert!(verify_text(&edited, trusted).is_err(), "edited value");

        let dropped = [lines[0], lines[2], lines[3]].join("\n");
        assert!(verify_text(&dropped, trusted).is_err(), "dropped line");

        let swapped = [lines[1], lines[0], lines[2], lines[3]].join("\n");
        assert!(verify_text(&swapped, trusted).is_err(), "reordered lines");

        let unsealed = lines[..3].join("\n");
        assert!(verify_text(&unsealed, trusted).is_err(), "seal removed");
        assert!(
            verify_text(&unsealed, None).is_ok(),
            "chain alone still checks"
        );

        // A forger rewrites the data, rebuilds the chain and re-seals with a
        // key of their own: the chain is consistent, the key is not trusted.
        let mut forged = Ledger::new();
        forged.append(1, "run.start", "vantage=Karachi").unwrap();
        let mut rng = rand::rngs::StdRng::seed_from_u64(4);
        let other = alg::sig_keygen(SigAlg::MlDsa87, &mut rng);
        let forged_text = forged.to_text(Some(&forged.seal(&other).unwrap()));
        assert!(verify_text(&forged_text, None).is_ok());
        assert_eq!(
            verify_text(&forged_text, trusted),
            Err(Error::Integrity("the seal is by another key"))
        );
    }

    /// Every character of a ledger counts, those that carry no meaning
    /// included.
    #[test]
    fn a_second_spelling_of_the_same_entry_is_refused() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(5);
        let key = alg::sig_keygen(SigAlg::MlDsa87, &mut rng);
        let mut l = Ledger::new();
        l.append(7, "run.start", "a\tb").unwrap();
        let text = l.to_text(Some(&l.seal(&key).unwrap()));
        verify_text(&text, None).unwrap();
        let head = to_hex(&l.head());
        for (from, to) in [
            ("0\t7\t", "0\t+7\t".to_string()),
            ("0\t7\t", "0\t07\t".to_string()),
            ("a\\tb", "a\\u{9}b".to_string()),
            ("seal\t0105", "seal\t105".to_string()),
            (head.as_str(), head.to_uppercase()),
        ] {
            assert!(text.contains(from), "{from:?}");
            assert!(
                verify_text(&text.replace(from, &to), None).is_err(),
                "{to:?}"
            );
        }
    }

    #[test]
    fn hex_that_is_no_hex_is_an_error() {
        for bad in ["0", "0g", "AB", "+1", "a\u{e9}b", "\u{e9}\u{e9}"] {
            assert!(from_hex(bad).is_err(), "{bad:?}");
        }
        assert_eq!(from_hex("00ff1a").unwrap(), [0x00, 0xff, 0x1a]);
        assert_eq!(from_hex("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn values_cannot_forge_separators() {
        for v in ["a\tb", "x\ny", "\\t", "\u{1b}[2J", "plain"] {
            assert_eq!(unescape(&escape(v)).unwrap(), v);
            assert!(!escape(v).contains('\t') && !escape(v).contains('\n'));
        }
        let mut l = Ledger::new();
        assert!(l.append(0, "Bad Kind", "").is_err());
    }
}
