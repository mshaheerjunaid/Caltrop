//! SHA3-512 helpers and the running handshake transcript.
//!
//! Caltrop treats SHA-3 as a common assumption outside the families, because
//! ML-KEM and HQC already depend on it internally. SLH-DSA uses its SHA-2
//! parameter set, so a weakness specific to SHA-2 that breaks the hash family
//! does not reach the transcript, the combiner or the landmark trees.
//!
//! The transcript, the key schedule, the combiner and the landmark trees all
//! use SHA3-512. Its 256-bit collision resistance keeps the symmetric layer at
//! the same category as the public-key schemes; SHA3-256 would give only 128
//! bits against the collisions a transcript or certificate forgery needs.

use sha3::{Digest, Sha3_512};

pub const HASH_LEN: usize = 64;

pub type Hash = [u8; HASH_LEN];

/// SHA3-512 over the concatenation of `parts`.
pub fn sha3_512(parts: &[&[u8]]) -> Hash {
    let mut h = Sha3_512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Running hash over every handshake message, in order.
#[derive(Clone, Default)]
pub struct Transcript {
    hasher: Sha3_512,
    messages: usize,
}

impl Transcript {
    pub fn new() -> Self {
        Transcript {
            hasher: Sha3_512::new(),
            messages: 0,
        }
    }

    pub fn add(&mut self, encoded_message: &[u8]) {
        self.hasher.update(encoded_message);
        self.messages += 1;
    }

    /// Hash of everything added so far; the transcript keeps running.
    pub fn current(&self) -> Hash {
        self.hasher.clone().finalize().into()
    }

    pub fn message_count(&self) -> usize {
        self.messages
    }
}

impl std::fmt::Debug for Transcript {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Transcript({} messages)", self.messages)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_answer_for_empty_input() {
        // FIPS 202 SHA3-512 of the empty string.
        let expect = [
            0xa6, 0x9f, 0x73, 0xcc, 0xa2, 0x3a, 0x9a, 0xc5, 0xc8, 0xb5, 0x67, 0xdc, 0x18, 0x5a,
            0x75, 0x6e, 0x97, 0xc9, 0x82, 0x16, 0x4f, 0xe2, 0x58, 0x59, 0xe0, 0xd1, 0xdc, 0xc1,
            0x47, 0x5c, 0x80, 0xa6, 0x15, 0xb2, 0x12, 0x3a, 0xf1, 0xf5, 0xf9, 0x4c, 0x11, 0xe3,
            0xe9, 0x40, 0x2c, 0x3a, 0xc5, 0x58, 0xf5, 0x00, 0x19, 0x9d, 0x95, 0xb6, 0xd3, 0xe3,
            0x01, 0x75, 0x85, 0x86, 0x28, 0x1d, 0xcd, 0x26,
        ];
        assert_eq!(sha3_512(&[]), expect);
    }

    #[test]
    fn transcript_matches_one_shot_hash() {
        let mut t = Transcript::new();
        t.add(b"client hello");
        t.add(b"server hello");
        assert_eq!(t.current(), sha3_512(&[b"client hello", b"server hello"]));
        assert_eq!(t.message_count(), 2);
    }
}
