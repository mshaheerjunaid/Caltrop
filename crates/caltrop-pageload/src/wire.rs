//! The small binary encoding shared by archives and by HTTP exchanges over
//! Caltrop streams.
//!
//! Each request travels on its own bidirectional QUIC stream, one stream per
//! request as in HTTP/3, so a lost packet stalls only the request it
//! belongs to. The client writes a request frame and finishes its side; the
//! server answers with a response head and then the body until the end of
//! the stream. Headers are sent as they are, without HTTP/3's QPACK
//! compression; the same bytes cross the link in every arm, so the
//! comparison between arms is unaffected.

pub const MAX_URL: usize = 64 * 1024;
pub const MAX_HEADERS: usize = 512;
pub const MAX_NAME: usize = 1024;
pub const MAX_VALUE: usize = 64 * 1024;
pub const MAX_REQUEST_BODY: usize = 16 * 1024 * 1024;
pub const MAX_RESPONSE_BODY: usize = 64 * 1024 * 1024;

const REQUEST_MAGIC: &[u8; 4] = b"CHQ1";
const RESPONSE_MAGIC: &[u8; 4] = b"CHS1";

/// Set on a response the archive did not hold; the body is a short 404.
pub const FLAG_MISS: u8 = 1;
/// Set on a response matched by origin and path with a different query.
pub const FLAG_FUZZY: u8 = 2;

pub type Headers = Vec<(String, Vec<u8>)>;

/// Appends length-prefixed fields.
#[derive(Default)]
pub struct Writer(pub Vec<u8>);

impl Writer {
    pub fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    pub fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub fn short(&mut self, b: &[u8]) {
        self.u16(b.len() as u16);
        self.0.extend_from_slice(b);
    }
    pub fn long(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.0.extend_from_slice(b);
    }
    pub fn headers(&mut self, h: &[(String, Vec<u8>)]) {
        self.u16(h.len() as u16);
        for (n, v) in h {
            self.short(n.as_bytes());
            self.long(v);
        }
    }
}

/// Reads what [`Writer`] wrote, refusing anything over the limits.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

pub type Result<T> = std::result::Result<T, String>;

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Reader<'a> {
        Reader { buf, pos: 0 }
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or("length overflow")?;
        let s = self.buf.get(self.pos..end).ok_or("truncated")?;
        self.pos = end;
        Ok(s)
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().map_err(|_| "u16")?,
        ))
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().map_err(|_| "u32")?,
        ))
    }
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| "u64")?,
        ))
    }
    pub fn short(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = self.u16()? as usize;
        if n > max {
            return Err(format!("field of {n} bytes over its limit of {max}"));
        }
        self.take(n)
    }
    pub fn long(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(format!("field of {n} bytes over its limit of {max}"));
        }
        self.take(n)
    }
    pub fn text(&mut self, max: usize) -> Result<String> {
        String::from_utf8(self.short(max)?.to_vec()).map_err(|_| "text is not UTF-8".into())
    }
    pub fn long_text(&mut self, max: usize) -> Result<String> {
        String::from_utf8(self.long(max)?.to_vec()).map_err(|_| "text is not UTF-8".into())
    }
    pub fn headers(&mut self) -> Result<Headers> {
        let n = self.u16()? as usize;
        if n > MAX_HEADERS {
            return Err(format!("{n} headers is over the limit of {MAX_HEADERS}"));
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let name = self.text(MAX_NAME)?;
            let value = self.long(MAX_VALUE)?.to_vec();
            out.push((name, value));
        }
        Ok(out)
    }
    pub fn rest(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }
    pub fn done(&self) -> bool {
        self.pos == self.buf.len()
    }
}

/// One HTTP request as the replay server sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    /// Absolute URL: scheme, authority, path and query.
    pub url: String,
    pub headers: Headers,
    pub body: Vec<u8>,
}

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.0.extend_from_slice(REQUEST_MAGIC);
        w.short(self.method.as_bytes());
        w.long(self.url.as_bytes());
        w.headers(&self.headers);
        w.long(&self.body);
        w.0
    }

    pub fn decode(bytes: &[u8]) -> Result<Request> {
        let mut r = Reader::new(bytes);
        if r.take(4)? != REQUEST_MAGIC {
            return Err("not a request frame".into());
        }
        let method = r.text(32)?;
        let url = r.long_text(MAX_URL)?;
        let headers = r.headers()?;
        let body = r.long(MAX_REQUEST_BODY)?.to_vec();
        if !r.done() {
            return Err("bytes after the request".into());
        }
        if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err("bad method".into());
        }
        Ok(Request {
            method,
            url,
            headers,
            body,
        })
    }
}

/// The head of a response; the body follows on the stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseHead {
    pub status: u16,
    pub flags: u8,
    pub headers: Headers,
    pub body_len: u64,
}

impl ResponseHead {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.0.extend_from_slice(RESPONSE_MAGIC);
        w.u16(self.status);
        w.u8(self.flags);
        w.headers(&self.headers);
        w.u64(self.body_len);
        w.0
    }

    /// Parses a head from the front of `bytes`, returning it and how many
    /// bytes it took, or `None` when more bytes are needed.
    pub fn decode_prefix(bytes: &[u8]) -> Result<Option<(ResponseHead, usize)>> {
        let mut r = Reader::new(bytes);
        let head = (|| -> Result<ResponseHead> {
            if r.take(4)? != RESPONSE_MAGIC {
                return Err("not a response frame".into());
            }
            let status = r.u16()?;
            let flags = r.u8()?;
            let headers = r.headers()?;
            let body_len = r.u64()?;
            if !(100..=599).contains(&status) || body_len > MAX_RESPONSE_BODY as u64 {
                return Err("bad status or body length".into());
            }
            Ok(ResponseHead {
                status,
                flags,
                headers,
                body_len,
            })
        })();
        match head {
            Ok(h) => Ok(Some((h, bytes.len() - r.rest().len()))),
            Err(e) if e == "truncated" && bytes.len() < 4 * 1024 * 1024 => Ok(None),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_and_heads_round_trip() {
        let req = Request {
            method: "GET".into(),
            url: "https://www.example.test/a?b=1".into(),
            headers: vec![("accept".into(), b"text/html".to_vec())],
            body: vec![],
        };
        assert_eq!(Request::decode(&req.encode()).unwrap(), req);
        let head = ResponseHead {
            status: 200,
            flags: FLAG_FUZZY,
            headers: vec![("content-type".into(), b"text/html".to_vec())],
            body_len: 12,
        };
        let mut bytes = head.encode();
        let n = bytes.len();
        bytes.extend_from_slice(b"hello, world");
        let (got, used) = ResponseHead::decode_prefix(&bytes).unwrap().unwrap();
        assert_eq!((got, used), (head, n));
        assert_eq!(ResponseHead::decode_prefix(&bytes[..n - 1]).unwrap(), None);
    }

    #[test]
    fn damaged_frames_are_refused() {
        let req = Request {
            method: "GET".into(),
            url: "https://x.test/".into(),
            headers: vec![],
            body: vec![],
        };
        let mut b = req.encode();
        b.push(0);
        assert!(Request::decode(&b).is_err());
        let mut b = req.encode();
        b[0] = b'X';
        assert!(Request::decode(&b).is_err());
        let mut w = Writer::default();
        w.0.extend_from_slice(b"CHQ1");
        w.short(b"get");
        w.long(b"https://x.test/");
        w.headers(&[]);
        w.long(b"");
        assert!(Request::decode(&w.0).is_err());
        let mut w = Writer::default();
        w.0.extend_from_slice(b"CHS1");
        w.u16(200);
        w.u8(0);
        w.u16(60_000);
        assert!(ResponseHead::decode_prefix(&w.0).is_err());
    }
}
