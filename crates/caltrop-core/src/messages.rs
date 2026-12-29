//! Handshake messages and their wire encoding.
//!
//! Each message is `type (1) || length (3) || body`, as in TLS 1.3. The
//! transcript hashes these exact bytes, so every field below is covered by
//! the Finished MACs and, in the signed tiers, by CertificateVerify.
//!
//! A busy server may answer with BatchCertificateVerify instead, a
//! signature shared by several handshakes plus this one's place in the
//! batch; see [`crate::batch`].
//!
//! Decoding is strict on purpose: a declared length above
//! [`MAX_MESSAGE_LEN`], an algorithm or tier listed twice, an unsafe server
//! name or a trailing byte all end the handshake before any expensive
//! cryptography runs.

use crate::alg::{KemAlg, SigAlg};
use crate::batch::{BatchProof, MAX_PATH, NONCE_LEN};
use crate::codec::{Reader, Writer};
use crate::error::{Error, Result};
use crate::hash::{Hash, HASH_LEN};
use crate::mtc::MtcCertificate;
use crate::pki::{Chain, ChainCertificate};
use caltrop_params::TierId;

/// Protocol version carried in both hellos.
pub const VERSION: u16 = 0xCA17;

/// Largest message body accepted. The biggest honest message is Tier 4's
/// ServerHello with 37.7 kB of ciphertexts, so 64 KiB leaves room while
/// capping what a peer can make us buffer.
pub const MAX_MESSAGE_LEN: usize = 64 * 1024;

/// Largest server name, as for DNS names.
pub const MAX_SERVER_NAME: usize = 253;

/// Most entries in a key-share or ciphertext list.
pub const MAX_KEM_LIST: usize = 8;

pub mod msg_type {
    pub const CLIENT_HELLO: u8 = 1;
    pub const SERVER_HELLO: u8 = 2;
    pub const ENCRYPTED_EXTENSIONS: u8 = 8;
    pub const CERTIFICATE: u8 = 11;
    pub const CERTIFICATE_VERIFY: u8 = 15;
    pub const BATCH_CERTIFICATE_VERIFY: u8 = 16;
    pub const FINISHED: u8 = 20;
    pub const KEM_ENCAPSULATION: u8 = 30;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientHello {
    pub random: [u8; 32],
    pub server_name: String,
    /// Tiers in the client's order of preference.
    pub offered: Vec<TierId>,
    pub key_shares: Vec<(KemAlg, Vec<u8>)>,
    /// Opaque transport parameters (QUIC's, when Caltrop runs inside QUIC).
    pub transport_parameters: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerHello {
    pub random: [u8; 32],
    pub selected: TierId,
    pub ciphertexts: Vec<(KemAlg, Vec<u8>)>,
}

/// The server's transport parameters, sent under handshake keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedExtensions {
    pub transport_parameters: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertificatePayload {
    Chain(Chain),
    Mtc(MtcCertificate),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateVerify {
    pub alg: SigAlg,
    pub signature: Vec<u8>,
}

/// A CertificateVerify signature shared by a batch of handshakes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchCertificateVerify {
    pub alg: SigAlg,
    pub signature: Vec<u8>,
    pub proof: BatchProof,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KemEncapsulation {
    pub ciphertexts: Vec<(KemAlg, Vec<u8>)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    ClientHello(ClientHello),
    ServerHello(ServerHello),
    EncryptedExtensions(EncryptedExtensions),
    Certificate(CertificatePayload),
    CertificateVerify(CertificateVerify),
    BatchCertificateVerify(BatchCertificateVerify),
    Finished(Hash),
    KemEncapsulation(KemEncapsulation),
}

const CERT_FORM_CHAIN: u8 = 0;
const CERT_FORM_MTC: u8 = 1;

fn encode_kem_list(w: &mut Writer, list: &[(KemAlg, Vec<u8>)]) {
    w.u8(list.len() as u8);
    for (alg, bytes) in list {
        w.u16(alg.code()).vec24(bytes);
    }
}

fn decode_kem_list(r: &mut Reader<'_>) -> Result<Vec<(KemAlg, Vec<u8>)>> {
    let n = r.u8()? as usize;
    if n > MAX_KEM_LIST {
        return Err(Error::Decode("a list of too many KEM entries"));
    }
    let mut out: Vec<(KemAlg, Vec<u8>)> = Vec::with_capacity(n);
    for _ in 0..n {
        let code = r.u16()?;
        let alg = KemAlg::from_code(code).ok_or(Error::UnknownAlgorithm(code))?;
        if out.iter().any(|(a, _)| *a == alg) {
            return Err(Error::Duplicate(code));
        }
        out.push((alg, r.vec24()?.to_vec()));
    }
    Ok(out)
}

/// Accepts names of DNS length made of ASCII letters, digits, dots, hyphens,
/// underscores and colons, so a name can never smuggle control characters
/// into logs or the interface.
pub fn check_server_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= MAX_SERVER_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'));
    if ok {
        Ok(())
    } else {
        Err(Error::BadServerName)
    }
}

impl Message {
    pub fn msg_type(&self) -> u8 {
        match self {
            Message::ClientHello(_) => msg_type::CLIENT_HELLO,
            Message::ServerHello(_) => msg_type::SERVER_HELLO,
            Message::EncryptedExtensions(_) => msg_type::ENCRYPTED_EXTENSIONS,
            Message::Certificate(_) => msg_type::CERTIFICATE,
            Message::CertificateVerify(_) => msg_type::CERTIFICATE_VERIFY,
            Message::BatchCertificateVerify(_) => msg_type::BATCH_CERTIFICATE_VERIFY,
            Message::Finished(_) => msg_type::FINISHED,
            Message::KemEncapsulation(_) => msg_type::KEM_ENCAPSULATION,
        }
    }

    pub fn name(&self) -> &'static str {
        name_of(self.msg_type())
    }

    fn encode_body(&self, w: &mut Writer) {
        match self {
            Message::ClientHello(ch) => {
                w.u16(VERSION)
                    .raw(&ch.random)
                    .vec8(ch.server_name.as_bytes());
                let codes: Vec<u8> = ch.offered.iter().map(|t| t.code()).collect();
                w.vec8(&codes);
                encode_kem_list(w, &ch.key_shares);
                w.vec16(&ch.transport_parameters);
            }
            Message::ServerHello(sh) => {
                w.u16(VERSION).raw(&sh.random).u8(sh.selected.code());
                encode_kem_list(w, &sh.ciphertexts);
            }
            Message::EncryptedExtensions(ee) => {
                w.vec16(&ee.transport_parameters);
            }
            Message::Certificate(CertificatePayload::Chain(chain)) => {
                w.u8(CERT_FORM_CHAIN).u8(chain.certificates.len() as u8);
                for c in &chain.certificates {
                    c.encode(w);
                }
            }
            Message::Certificate(CertificatePayload::Mtc(m)) => {
                w.u8(CERT_FORM_MTC);
                m.encode(w);
            }
            Message::CertificateVerify(cv) => {
                w.u16(cv.alg.code()).vec24(&cv.signature);
            }
            Message::BatchCertificateVerify(b) => {
                let p = &b.proof;
                w.u16(b.alg.code())
                    .vec24(&b.signature)
                    .raw(&p.id)
                    .u16(p.size)
                    .u16(p.index)
                    .raw(&p.nonce)
                    .u8(u8::try_from(p.path.len()).expect("a batch path is at most six hashes"));
                for h in &p.path {
                    w.raw(h);
                }
            }
            Message::Finished(mac) => {
                w.raw(mac);
            }
            Message::KemEncapsulation(k) => {
                encode_kem_list(w, &k.ciphertexts);
            }
        }
    }

    /// Full encoding: type, three-byte length, body.
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Writer::new();
        self.encode_body(&mut body);
        let mut w = Writer::new();
        w.u8(self.msg_type()).vec24(body.as_bytes());
        w.into_bytes()
    }

    fn decode_body(t: u8, body: &[u8]) -> Result<Message> {
        let mut r = Reader::new(body, "handshake message");
        let msg = match t {
            msg_type::CLIENT_HELLO => {
                if r.u16()? != VERSION {
                    return Err(Error::Decode("ClientHello version"));
                }
                let random = r.fixed::<32>()?;
                let server_name = String::from_utf8(r.vec8()?.to_vec())
                    .map_err(|_| Error::Decode("server name"))?;
                check_server_name(&server_name)?;
                let mut offered: Vec<TierId> = Vec::new();
                for c in r.vec8()? {
                    let t = TierId::from_code(*c).ok_or(Error::UnknownTier(*c))?;
                    if offered.contains(&t) {
                        return Err(Error::Duplicate(u16::from(*c)));
                    }
                    offered.push(t);
                }
                let key_shares = decode_kem_list(&mut r)?;
                let transport_parameters = r.vec16()?.to_vec();
                Message::ClientHello(ClientHello {
                    random,
                    server_name,
                    offered,
                    key_shares,
                    transport_parameters,
                })
            }
            msg_type::SERVER_HELLO => {
                if r.u16()? != VERSION {
                    return Err(Error::Decode("ServerHello version"));
                }
                let random = r.fixed::<32>()?;
                let code = r.u8()?;
                let selected = TierId::from_code(code).ok_or(Error::UnknownTier(code))?;
                let ciphertexts = decode_kem_list(&mut r)?;
                Message::ServerHello(ServerHello {
                    random,
                    selected,
                    ciphertexts,
                })
            }
            msg_type::ENCRYPTED_EXTENSIONS => Message::EncryptedExtensions(EncryptedExtensions {
                transport_parameters: r.vec16()?.to_vec(),
            }),
            msg_type::CERTIFICATE => match r.u8()? {
                CERT_FORM_CHAIN => {
                    let n = r.u8()? as usize;
                    if n == 0 || n > 4 {
                        return Err(Error::BadCertificate("chain length"));
                    }
                    let mut certificates = Vec::with_capacity(n);
                    for _ in 0..n {
                        certificates.push(ChainCertificate::decode(&mut r)?);
                    }
                    Message::Certificate(CertificatePayload::Chain(Chain { certificates }))
                }
                CERT_FORM_MTC => {
                    Message::Certificate(CertificatePayload::Mtc(MtcCertificate::decode(&mut r)?))
                }
                _ => return Err(Error::Decode("certificate form")),
            },
            msg_type::CERTIFICATE_VERIFY => {
                let code = r.u16()?;
                let alg = SigAlg::from_code(code).ok_or(Error::UnknownAlgorithm(code))?;
                let signature = r.vec24()?.to_vec();
                Message::CertificateVerify(CertificateVerify { alg, signature })
            }
            msg_type::BATCH_CERTIFICATE_VERIFY => {
                let code = r.u16()?;
                let alg = SigAlg::from_code(code).ok_or(Error::UnknownAlgorithm(code))?;
                let signature = r.vec24()?.to_vec();
                let id = r.fixed::<NONCE_LEN>()?;
                let size = r.u16()?;
                let index = r.u16()?;
                let nonce = r.fixed::<NONCE_LEN>()?;
                let n = usize::from(r.u8()?);
                if n > MAX_PATH {
                    return Err(Error::Decode("batch path"));
                }
                let mut path = Vec::with_capacity(n);
                for _ in 0..n {
                    path.push(r.fixed::<HASH_LEN>()?);
                }
                let proof = BatchProof {
                    id,
                    size,
                    index,
                    nonce,
                    path,
                };
                if !proof.well_formed() {
                    return Err(Error::Decode("batch shape"));
                }
                Message::BatchCertificateVerify(BatchCertificateVerify {
                    alg,
                    signature,
                    proof,
                })
            }
            msg_type::FINISHED => Message::Finished(r.fixed::<HASH_LEN>()?),
            msg_type::KEM_ENCAPSULATION => Message::KemEncapsulation(KemEncapsulation {
                ciphertexts: decode_kem_list(&mut r)?,
            }),
            other => {
                return Err(Error::UnexpectedMessage {
                    expected: "a known message type",
                    got: other,
                })
            }
        };
        r.finish()?;
        Ok(msg)
    }

    /// Length of the first complete message in `buf`, `None` when more
    /// bytes are needed. Rejects an oversized declaration at once, so a
    /// streaming reader never buffers past the limit.
    pub fn frame_len(buf: &[u8]) -> Result<Option<usize>> {
        if buf.len() < 4 {
            return Ok(None);
        }
        let len = (usize::from(buf[1]) << 16) | (usize::from(buf[2]) << 8) | usize::from(buf[3]);
        if len > MAX_MESSAGE_LEN {
            return Err(Error::MessageTooLarge(len));
        }
        if buf.len() < 4 + len {
            return Ok(None);
        }
        Ok(Some(4 + len))
    }

    /// Decodes exactly one framed message.
    pub fn decode_one(bytes: &[u8]) -> Result<Message> {
        match Message::frame_len(bytes)? {
            Some(n) if n == bytes.len() => Message::decode_body(bytes[0], &bytes[4..]),
            _ => Err(Error::Decode("single message framing")),
        }
    }

    /// Splits a flight into messages, keeping each one's exact bytes for the
    /// transcript.
    pub fn decode_flight(bytes: &[u8]) -> Result<Vec<(Message, Vec<u8>)>> {
        let mut out = Vec::new();
        let mut rest = bytes;
        while !rest.is_empty() {
            let n = Message::frame_len(rest)?.ok_or(Error::Decode("truncated message"))?;
            let (one, tail) = rest.split_at(n);
            out.push((Message::decode_body(one[0], &one[4..])?, one.to_vec()));
            rest = tail;
        }
        Ok(out)
    }
}

/// Human name of a message type, for errors and the interface.
pub fn name_of(t: u8) -> &'static str {
    match t {
        msg_type::CLIENT_HELLO => "ClientHello",
        msg_type::SERVER_HELLO => "ServerHello",
        msg_type::ENCRYPTED_EXTENSIONS => "EncryptedExtensions",
        msg_type::CERTIFICATE => "Certificate",
        msg_type::CERTIFICATE_VERIFY => "CertificateVerify",
        msg_type::BATCH_CERTIFICATE_VERIFY => "BatchCertificateVerify",
        msg_type::FINISHED => "Finished",
        msg_type::KEM_ENCAPSULATION => "KemEncapsulation",
        _ => "unknown",
    }
}

/// The content a CertificateVerify signature covers, after TLS 1.3.
pub fn certificate_verify_content(transcript_hash: &Hash) -> Vec<u8> {
    let mut v = vec![0x20u8; 64];
    v.extend_from_slice(b"caltrop server CertificateVerify\0");
    v.extend_from_slice(transcript_hash);
    v
}

/// The content a batch signature covers: the tree's identifier, its size
/// and its root, under a context string of its own.
pub fn batch_certificate_verify_content(id: &[u8; NONCE_LEN], size: u16, root: &Hash) -> Vec<u8> {
    let mut v = vec![0x20u8; 64];
    v.extend_from_slice(b"caltrop server BatchCertificateVerify\0");
    v.extend_from_slice(id);
    v.extend_from_slice(&size.to_be_bytes());
    v.extend_from_slice(root);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello() -> ClientHello {
        ClientHello {
            random: [1; 32],
            server_name: "example.pk".into(),
            offered: vec![TierId::T3, TierId::T0],
            key_shares: vec![(KemAlg::X448, vec![9; 56])],
            transport_parameters: vec![0x01, 0x02],
        }
    }

    #[test]
    fn hellos_round_trip() {
        let ch = Message::ClientHello(hello());
        let sh = Message::ServerHello(ServerHello {
            random: [2; 32],
            selected: TierId::T3,
            ciphertexts: vec![(KemAlg::X448, vec![8; 56])],
        });
        let ee = Message::EncryptedExtensions(EncryptedExtensions {
            transport_parameters: vec![7; 40],
        });
        let mut flight = ch.encode();
        flight.extend(sh.encode());
        flight.extend(ee.encode());
        let parsed = Message::decode_flight(&flight).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].0, ch);
        assert_eq!(parsed[1].0, sh);
        assert_eq!(parsed[2].0, ee);
        assert_eq!(parsed[0].1, ch.encode());
        assert_eq!(Message::decode_one(&ee.encode()).unwrap(), ee);
    }

    #[test]
    fn trailing_garbage_is_rejected() {
        let mut bytes = Message::Finished([0; HASH_LEN]).encode();
        bytes.push(0);
        assert!(Message::decode_flight(&bytes).is_err());
    }

    #[test]
    fn oversized_declarations_are_refused_before_buffering() {
        let mut bytes = vec![msg_type::FINISHED, 0xFF, 0xFF, 0xFF];
        assert_eq!(
            Message::frame_len(&bytes),
            Err(Error::MessageTooLarge(0xFF_FFFF))
        );
        bytes.truncate(3);
        assert_eq!(Message::frame_len(&bytes), Ok(None));
    }

    #[test]
    fn duplicates_and_unsafe_names_are_refused() {
        let mut ch = hello();
        ch.key_shares.push((KemAlg::X448, vec![9; 56]));
        let enc = Message::ClientHello(ch).encode();
        assert_eq!(
            Message::decode_flight(&enc),
            Err(Error::Duplicate(KemAlg::X448.code()))
        );

        let mut ch = hello();
        ch.offered.push(TierId::T3);
        assert!(matches!(
            Message::decode_flight(&Message::ClientHello(ch).encode()),
            Err(Error::Duplicate(_))
        ));

        for bad in ["", "evil\nlog", "a b", "\u{1b}[31m"] {
            let mut ch = hello();
            ch.server_name = bad.into();
            assert_eq!(
                Message::decode_flight(&Message::ClientHello(ch).encode()),
                Err(Error::BadServerName),
                "{bad:?}"
            );
        }
        assert!(check_server_name("caltrop.test").is_ok());
        assert!(check_server_name(&"a".repeat(254)).is_err());
    }
}
