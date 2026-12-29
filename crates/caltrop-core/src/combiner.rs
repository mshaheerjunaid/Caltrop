//! The shared-secret combiner.
//!
//! Every component's shared secret is hashed together with its ciphertext and
//! public key under a label, in the spirit of the split-key PRF combiners of
//! Giacon, Heuer and Poettering (eprint 2018/024) and the X-Wing and
//! hybrid-KEM drafts. Modelling SHA3-512 as a random oracle, the output stays
//! secret while any one component's shared secret does, and binding each
//! ciphertext and key stops an attacker from mixing components across
//! sessions.

use crate::codec::Writer;
use crate::hash::{sha3_512, Hash};

/// Domain separator for version 1 of the combiner.
pub const COMBINER_V1: &[u8] = b"caltrop-combiner-v1";

/// One component of a combined key exchange.
#[derive(Clone, Copy, Debug)]
pub struct Component<'a> {
    pub alg: u16,
    pub shared_secret: &'a [u8],
    pub ciphertext: &'a [u8],
    pub public_key: &'a [u8],
}

/// Combines components into one 64-byte secret. `label` separates the
/// ephemeral exchange from the static (authentication) exchange.
pub fn combine(label: &[u8], components: &[Component<'_>]) -> Hash {
    assert!(
        !components.is_empty(),
        "a combiner needs at least one component"
    );
    let mut w = Writer::new();
    w.vec8(COMBINER_V1).vec8(label).u8(components.len() as u8);
    for c in components {
        w.u16(c.alg)
            .vec16(c.shared_secret)
            .vec24(c.ciphertext)
            .vec24(c.public_key);
    }
    sha3_512(&[w.as_bytes()])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn comps<'a>(ss: &'a [u8], ct: &'a [u8]) -> Vec<Component<'a>> {
        vec![
            Component {
                alg: 1,
                shared_secret: ss,
                ciphertext: ct,
                public_key: b"pk1",
            },
            Component {
                alg: 2,
                shared_secret: b"second",
                ciphertext: b"ct2",
                public_key: b"pk2",
            },
        ]
    }

    #[test]
    fn every_input_changes_the_output() {
        let base = combine(b"eph", &comps(b"first", b"ct1"));
        assert_ne!(base, combine(b"static", &comps(b"first", b"ct1")));
        assert_ne!(base, combine(b"eph", &comps(b"firsT", b"ct1")));
        assert_ne!(base, combine(b"eph", &comps(b"first", b"ct2")));
    }

    #[test]
    fn boundaries_are_unambiguous() {
        // Moving a byte between fields must change the output.
        let a = combine(
            b"eph",
            &[Component {
                alg: 1,
                shared_secret: b"ab",
                ciphertext: b"c",
                public_key: b"",
            }],
        );
        let b = combine(
            b"eph",
            &[Component {
                alg: 1,
                shared_secret: b"a",
                ciphertext: b"bc",
                public_key: b"",
            }],
        );
        assert_ne!(a, b);
    }
}
