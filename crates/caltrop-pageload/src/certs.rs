//! Certificates for the leg between Chrome and the local front end.
//!
//! Chrome is unmodified and speaks ordinary HTTPS to whatever host a page
//! names. The front end answers for every host with a certificate minted on
//! the spot from a throwaway local authority, and Chrome is told, through
//! its `--ignore-certificate-errors-spki-list` switch, to accept a chain
//! that carries this run's one leaf key. Nothing is installed into the
//! system or the browser's trust store, and the key dies with the process.
//! This leg runs over the loopback interface, outside the emulated link,
//! and is identical in every arm.

use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PublicKeyData as _, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Standard base64 with padding, as Chrome expects SPKI hashes.
pub fn base64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        out.push(A[(n >> 18) as usize & 63] as char);
        out.push(A[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            A[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            A[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Decodes standard base64, as DevTools returns screenshots.
pub fn base64_decode(text: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for c in text.bytes().filter(|c| !c.is_ascii_whitespace()) {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return Err("not base64".into()),
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

/// The run's local authority and the one leaf key all its certificates
/// share.
pub struct LocalCa {
    issuer: Issuer<'static, KeyPair>,
    ca_der: CertificateDer<'static>,
    leaf_key: KeyPair,
    signing: Arc<dyn rustls::sign::SigningKey>,
    spki_hash: String,
    cache: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

impl std::fmt::Debug for LocalCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalCa")
            .field("spki_hash", &self.spki_hash)
            .finish_non_exhaustive()
    }
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

impl LocalCa {
    pub fn new() -> Result<LocalCa, String> {
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(err)?;
        let mut params = CertificateParams::new(Vec::<String>::new()).map_err(err)?;
        params.distinguished_name.push(
            DnType::CommonName,
            "Caltrop Page-Load Harness (this run only)",
        );
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_cert = params.self_signed(&ca_key).map_err(err)?;
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(err)?;
        let spki_hash = base64(&Sha256::digest(leaf_key.subject_public_key_info()));
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let signing = rustls::crypto::ring::sign::any_supported_type(&der).map_err(err)?;
        Ok(LocalCa {
            issuer: Issuer::new(params, ca_key),
            ca_der: ca_cert.der().clone(),
            leaf_key,
            signing,
            spki_hash,
            cache: Mutex::new(HashMap::new()),
        })
    }

    /// What Chrome's `--ignore-certificate-errors-spki-list` must carry.
    pub fn spki_hash(&self) -> &str {
        &self.spki_hash
    }

    /// The authority's certificate, for clients in tests.
    pub fn ca_der(&self) -> &CertificateDer<'static> {
        &self.ca_der
    }

    /// A certificate for `host`, made once and then reused.
    pub fn certified(&self, host: &str) -> Result<Arc<CertifiedKey>, String> {
        let host = host.to_ascii_lowercase();
        if let Some(c) = self.cache.lock().map_err(err)?.get(&host) {
            return Ok(c.clone());
        }
        let mut params = CertificateParams::new(vec![host.clone()]).map_err(err)?;
        params
            .distinguished_name
            .push(DnType::CommonName, host.clone());
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params
            .signed_by(&self.leaf_key, &self.issuer)
            .map_err(err)?;
        let ck = Arc::new(CertifiedKey::new(
            vec![cert.der().clone(), self.ca_der.clone()],
            self.signing.clone(),
        ));
        let mut cache = self.cache.lock().map_err(err)?;
        if cache.len() > 10_000 {
            cache.clear();
        }
        cache.insert(host, ck.clone());
        Ok(ck)
    }
}

/// Picks the certificate by the name Chrome asked for.
#[derive(Debug)]
pub struct Resolver(pub Arc<LocalCa>);

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name().unwrap_or("localhost");
        self.0.certified(name).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_the_rfc_vectors() {
        // RFC 4648, section 10.
        let cases = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (i, o) in cases {
            assert_eq!(base64(i.as_bytes()), o);
            assert_eq!(base64_decode(o).unwrap(), i.as_bytes());
        }
        assert!(base64_decode("ab$d").is_err());
    }

    #[test]
    fn every_host_gets_a_certificate_with_the_one_leaf_key() {
        let ca = LocalCa::new().unwrap();
        let a = ca.certified("www.example.test").unwrap();
        let b = ca.certified("cdn.example.test").unwrap();
        assert_ne!(a.cert[0], b.cert[0]);
        assert!(Arc::ptr_eq(&a, &ca.certified("WWW.example.test").unwrap()));
        assert_eq!(ca.spki_hash().len(), 44);
    }
}
