//! Key schedule built on HKDF-SHA3-512, following the shape of TLS 1.3
//! (RFC 9846, Section 7.1) and of KEMTLS for the KEM-authenticated tiers.
//!
//! Every secret-holding struct here is wiped when dropped and prints as
//! `redacted`, so a stray `{:?}` in a log line can never leak a key.

use crate::codec::Writer;
use crate::error::{Error, Result};
use crate::hash::{sha3_512, Hash, HASH_LEN};
use hkdf::SimpleHkdf;
use hmac::{KeyInit, Mac, SimpleHmac};
use sha3::Sha3_512;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const LABEL_PREFIX: &[u8] = b"caltrop ";

/// HKDF-Extract with SHA3-512.
pub fn extract(salt: &[u8], ikm: &[u8]) -> Hash {
    let (prk, _) = SimpleHkdf::<Sha3_512>::extract(Some(salt), ikm);
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&prk);
    out
}

/// HKDF-Expand-Label: the TLS 1.3 construction with a Caltrop prefix.
pub fn expand_label(secret: &Hash, label: &[u8], context: &[u8], len: usize) -> Zeroizing<Vec<u8>> {
    let mut full_label = LABEL_PREFIX.to_vec();
    full_label.extend_from_slice(label);
    let mut info = Writer::new();
    info.u16(len as u16).vec8(&full_label).vec8(context);
    let hk = SimpleHkdf::<Sha3_512>::from_prk(secret).expect("PRK has the hash length");
    let mut out = Zeroizing::new(vec![0u8; len]);
    hk.expand(info.as_bytes(), &mut out)
        .expect("output length is within HKDF limits");
    out
}

/// Derive-Secret(secret, label, transcript hash).
pub fn derive_secret(secret: &Hash, label: &[u8], transcript_hash: &Hash) -> Hash {
    let v = expand_label(secret, label, transcript_hash, HASH_LEN);
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&v);
    out
}

fn empty_hash() -> Hash {
    sha3_512(&[])
}

/// HMAC-SHA3-512 over a transcript hash.
pub fn finished_mac(key: &[u8], transcript_hash: &Hash) -> Hash {
    let mut mac =
        <SimpleHmac<Sha3_512> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(transcript_hash);
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

/// Constant-time check of a received Finished value.
pub fn verify_finished(key: &[u8], transcript_hash: &Hash, received: &[u8]) -> Result<()> {
    let mut mac =
        <SimpleHmac<Sha3_512> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(transcript_hash);
    mac.verify_slice(received).map_err(|_| Error::BadFinished)
}

/// A pair of traffic secrets, one per direction.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct TrafficPair {
    pub client: Hash,
    pub server: Hash,
}

impl fmt::Debug for TrafficPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TrafficPair(redacted)")
    }
}

/// Secrets after the ephemeral exchange, shared by every tier.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HandshakeSecrets {
    pub handshake_secret: Hash,
    pub client_handshake_traffic: Hash,
    pub server_handshake_traffic: Hash,
}

impl fmt::Debug for HandshakeSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HandshakeSecrets(redacted)")
    }
}

impl HandshakeSecrets {
    pub fn traffic(&self) -> TrafficPair {
        TrafficPair {
            client: self.client_handshake_traffic,
            server: self.server_handshake_traffic,
        }
    }
}

/// Runs the early and handshake stages. `ephemeral_secret` is the combiner
/// output over every ephemeral component; `th_server_hello` is the transcript
/// hash through ServerHello.
pub fn handshake_stage(ephemeral_secret: &Hash, th_server_hello: &Hash) -> HandshakeSecrets {
    let zeros = [0u8; HASH_LEN];
    let early = Zeroizing::new(extract(&zeros, &zeros));
    let derived = Zeroizing::new(derive_secret(&early, b"derived", &empty_hash()));
    let hs = Zeroizing::new(extract(derived.as_ref(), ephemeral_secret));
    HandshakeSecrets {
        handshake_secret: *hs,
        client_handshake_traffic: derive_secret(&hs, b"c hs traffic", th_server_hello),
        server_handshake_traffic: derive_secret(&hs, b"s hs traffic", th_server_hello),
    }
}

/// Master secret for the signed tiers (no authentication secret is mixed in).
pub fn master_secret_signed(hs: &HandshakeSecrets) -> Zeroizing<Hash> {
    let derived = Zeroizing::new(derive_secret(
        &hs.handshake_secret,
        b"derived",
        &empty_hash(),
    ));
    Zeroizing::new(extract(derived.as_ref(), &[0u8; HASH_LEN]))
}

/// Secrets after the client encapsulates to the server's static keys in the
/// KEM-authenticated tiers.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AuthenticatedSecrets {
    pub authenticated_handshake_secret: Hash,
    pub client_authenticated_traffic: Hash,
    pub server_authenticated_traffic: Hash,
    pub master_secret: Hash,
}

impl fmt::Debug for AuthenticatedSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthenticatedSecrets(redacted)")
    }
}

/// `static_secret` is the combiner output over the static components;
/// `th_kem` is the transcript hash through the client's KemEncapsulation.
pub fn authenticated_stage(
    hs: &HandshakeSecrets,
    static_secret: &Hash,
    th_kem: &Hash,
) -> AuthenticatedSecrets {
    let derived = Zeroizing::new(derive_secret(
        &hs.handshake_secret,
        b"derived",
        &empty_hash(),
    ));
    let ahs = Zeroizing::new(extract(derived.as_ref(), static_secret));
    let derived2 = Zeroizing::new(derive_secret(&ahs, b"derived", &empty_hash()));
    AuthenticatedSecrets {
        authenticated_handshake_secret: *ahs,
        client_authenticated_traffic: derive_secret(&ahs, b"c ahs traffic", th_kem),
        server_authenticated_traffic: derive_secret(&ahs, b"s ahs traffic", th_kem),
        master_secret: extract(derived2.as_ref(), &[0u8; HASH_LEN]),
    }
}

/// Finished key derived from a traffic or master secret.
pub fn finished_key(secret: &Hash, label: &[u8]) -> Zeroizing<Vec<u8>> {
    expand_label(secret, label, &[], HASH_LEN)
}

/// Application traffic secrets and the exporter secret.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ApplicationSecrets {
    pub client_application_traffic: Hash,
    pub server_application_traffic: Hash,
    pub exporter: Hash,
}

impl fmt::Debug for ApplicationSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApplicationSecrets(redacted)")
    }
}

impl ApplicationSecrets {
    pub fn traffic(&self) -> TrafficPair {
        TrafficPair {
            client: self.client_application_traffic,
            server: self.server_application_traffic,
        }
    }
}

/// `th_client` and `th_server` are the transcripts the two directions bind
/// to. Signed tiers pass the transcript through the server's Finished for
/// both. KEM tiers pass the transcript through the client's Finished for
/// both, so the client can install keys in both directions as soon as it
/// has encapsulated, which is what lets KEMTLS send its first request after
/// one round trip; the server's Finished, which follows, is then a key
/// confirmation that the client checks before it counts the server as
/// explicitly authenticated.
pub fn application_secrets(
    master: &Hash,
    th_client: &Hash,
    th_server: &Hash,
) -> ApplicationSecrets {
    ApplicationSecrets {
        client_application_traffic: derive_secret(master, b"c ap traffic", th_client),
        server_application_traffic: derive_secret(master, b"s ap traffic", th_server),
        exporter: derive_secret(master, b"exp master", th_server),
    }
}

/// The next generation of a traffic secret, for key updates.
pub fn next_traffic_secret(secret: &Hash) -> Hash {
    let v = expand_label(secret, b"quic ku", &[], HASH_LEN);
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&v);
    out
}

/// The TLS 1.3 exporter (RFC 9846, Section 7.5) over the exporter secret.
pub fn export(exporter: &Hash, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<()> {
    if out.len() > 255 * HASH_LEN {
        return Err(Error::MessageTooLarge(out.len()));
    }
    let per_label = Zeroizing::new(derive_secret(exporter, label, &empty_hash()));
    let v = expand_label(&per_label, b"exporter", &sha3_512(&[context]), out.len());
    out.copy_from_slice(&v);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_separate_outputs() {
        let s = [7u8; HASH_LEN];
        let t = [9u8; HASH_LEN];
        assert_ne!(
            derive_secret(&s, b"c hs traffic", &t),
            derive_secret(&s, b"s hs traffic", &t)
        );
    }

    #[test]
    fn finished_round_trip_and_rejection() {
        let key = finished_key(&[1u8; HASH_LEN], b"finished");
        let th = [2u8; HASH_LEN];
        let tag = finished_mac(&key, &th);
        verify_finished(&key, &th, &tag).unwrap();
        let mut bad = tag;
        bad[0] ^= 1;
        assert_eq!(verify_finished(&key, &th, &bad), Err(Error::BadFinished));
    }

    #[test]
    fn static_secret_changes_the_master() {
        let hs = handshake_stage(&[3u8; HASH_LEN], &[4u8; HASH_LEN]);
        let a = authenticated_stage(&hs, &[5u8; HASH_LEN], &[6u8; HASH_LEN]);
        let b = authenticated_stage(&hs, &[8u8; HASH_LEN], &[6u8; HASH_LEN]);
        assert_ne!(a.master_secret, b.master_secret);
    }

    #[test]
    fn secrets_never_print() {
        let hs = handshake_stage(&[3u8; HASH_LEN], &[4u8; HASH_LEN]);
        let shown = format!("{hs:?} {:?}", hs.traffic());
        assert_eq!(shown, "HandshakeSecrets(redacted) TrafficPair(redacted)");
    }

    #[test]
    fn exporter_and_key_update_are_label_separated() {
        let s = [5u8; HASH_LEN];
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        export(&s, b"one", b"", &mut a).unwrap();
        export(&s, b"two", b"", &mut b).unwrap();
        assert_ne!(a, b);
        assert_ne!(next_traffic_secret(&s), s);
        assert_ne!(
            next_traffic_secret(&next_traffic_secret(&s)),
            next_traffic_secret(&s)
        );
    }
}
