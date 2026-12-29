//! Landmark Merkle Tree Certificates, simplified for the prototype.
//!
//! An authority collects assertions into a batch, builds a Merkle tree over
//! them and signs the tree head once per signing family. Clients install
//! verified heads out of band (as a browser update would), so the handshake
//! carries only the assertion and an inclusion proof, never a signature. The
//! tree uses SHA3-512 with distinct prefixes for leaves, inner nodes and the
//! padding leaf, so a leaf can never be mistaken for a node.

use crate::alg::{self, SigAlg, SigKeyPair};
use crate::codec::{Reader, Writer};
use crate::error::{Error, Result};
use crate::hash::{sha3_512, Hash, HASH_LEN};
use crate::pki::Assertion;
use rand::CryptoRng;

const TREE_LABEL: &[u8] = b"caltrop mtc v1";

fn leaf_hash(assertion_bytes: &[u8]) -> Hash {
    sha3_512(&[TREE_LABEL, &[0x00], assertion_bytes])
}

fn node_hash(left: &Hash, right: &Hash) -> Hash {
    sha3_512(&[TREE_LABEL, &[0x01], left, right])
}

fn padding_leaf() -> Hash {
    sha3_512(&[TREE_LABEL, &[0x02]])
}

/// A complete binary tree over a batch, padded to a power of two.
#[derive(Clone, Debug)]
pub struct MerkleTree {
    levels: Vec<Vec<Hash>>,
    size: usize,
}

impl MerkleTree {
    pub fn build(leaves: &[Vec<u8>]) -> MerkleTree {
        assert!(!leaves.is_empty(), "a batch needs at least one assertion");
        let width = leaves.len().next_power_of_two();
        let mut level: Vec<Hash> = leaves.iter().map(|l| leaf_hash(l)).collect();
        level.resize(width, padding_leaf());
        let mut levels = vec![level];
        while levels.last().map(|l| l.len()).unwrap_or(0) > 1 {
            let prev = levels.last().expect("non-empty");
            let next: Vec<Hash> = prev.chunks(2).map(|p| node_hash(&p[0], &p[1])).collect();
            levels.push(next);
        }
        MerkleTree {
            levels,
            size: leaves.len(),
        }
    }

    pub fn root(&self) -> Hash {
        self.levels.last().expect("tree has a root")[0]
    }

    pub fn size(&self) -> usize {
        self.size
    }

    pub fn depth(&self) -> usize {
        self.levels.len() - 1
    }

    pub fn proof(&self, index: usize) -> InclusionProof {
        assert!(index < self.size, "index outside the batch");
        let mut path = Vec::with_capacity(self.depth());
        let mut i = index;
        for level in &self.levels[..self.levels.len() - 1] {
            path.push(level[i ^ 1]);
            i >>= 1;
        }
        InclusionProof {
            index: index as u32,
            path,
        }
    }
}

/// Position of a leaf and the sibling hashes from the leaf to the root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InclusionProof {
    pub index: u32,
    pub path: Vec<Hash>,
}

/// Recomputes the root from an assertion and its proof.
pub fn verify_inclusion(root: &Hash, assertion_bytes: &[u8], proof: &InclusionProof) -> bool {
    if proof.path.len() > 32 {
        return false;
    }
    let mut h = leaf_hash(assertion_bytes);
    let mut idx = proof.index as u64;
    for sibling in &proof.path {
        h = if idx & 1 == 0 {
            node_hash(&h, sibling)
        } else {
            node_hash(sibling, &h)
        };
        idx >>= 1;
    }
    idx == 0 && &h == root
}

/// A signed tree head that clients install ahead of time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandmarkHead {
    pub authority: String,
    pub id: u32,
    pub tree_size: u32,
    pub root: Hash,
    pub signatures: Vec<(SigAlg, Vec<u8>)>,
}

impl LandmarkHead {
    /// The bytes every landmark signature covers.
    pub fn signed_message(authority: &str, id: u32, tree_size: u32, root: &Hash) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(b"caltrop landmark v1\0")
            .vec8(authority.as_bytes())
            .u32(id)
            .u32(tree_size)
            .raw(root);
        w.into_bytes()
    }

    pub fn message(&self) -> Vec<u8> {
        LandmarkHead::signed_message(&self.authority, self.id, self.tree_size, &self.root)
    }
}

/// An authority that issues landmark batches, holding one signing key per
/// family that must vouch for each head.
pub struct MtcAuthority {
    pub name: String,
    pub signers: Vec<SigKeyPair>,
}

impl MtcAuthority {
    pub fn new<R: CryptoRng>(name: &str, algs: &[SigAlg], rng: &mut R) -> MtcAuthority {
        MtcAuthority {
            name: name.to_string(),
            signers: algs.iter().map(|a| alg::sig_keygen(*a, rng)).collect(),
        }
    }

    pub fn public_keys(&self) -> Vec<(SigAlg, Vec<u8>)> {
        self.signers
            .iter()
            .map(|k| (k.alg, k.public.clone()))
            .collect()
    }

    /// Builds the batch tree over `assertions` and signs its head as
    /// landmark `id`. Returns the head and one certificate per assertion.
    pub fn issue_batch(
        &self,
        id: u32,
        assertions: &[Assertion],
    ) -> Result<(LandmarkHead, Vec<MtcCertificate>)> {
        let encoded: Vec<Vec<u8>> = assertions.iter().map(|a| a.encode()).collect();
        let tree = MerkleTree::build(&encoded);
        let root = tree.root();
        let msg = LandmarkHead::signed_message(&self.name, id, tree.size() as u32, &root);
        let signatures = self
            .signers
            .iter()
            .map(|k| Ok((k.alg, alg::sign(&k.secret, &msg)?)))
            .collect::<Result<Vec<_>>>()?;
        let head = LandmarkHead {
            authority: self.name.clone(),
            id,
            tree_size: tree.size() as u32,
            root,
            signatures,
        };
        let certs = assertions
            .iter()
            .enumerate()
            .map(|(i, a)| MtcCertificate {
                assertion: a.clone(),
                landmark_id: id,
                proof: tree.proof(i),
            })
            .collect();
        Ok((head, certs))
    }
}

/// What the server sends in place of a chain: the assertion, the landmark it
/// sits under and the inclusion proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MtcCertificate {
    pub assertion: Assertion,
    pub landmark_id: u32,
    pub proof: InclusionProof,
}

impl MtcCertificate {
    pub fn encode(&self, w: &mut Writer) {
        w.vec24(&self.assertion.encode())
            .u32(self.landmark_id)
            .u32(self.proof.index)
            .u8(self.proof.path.len() as u8);
        for h in &self.proof.path {
            w.raw(h);
        }
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<MtcCertificate> {
        let assertion = Assertion::decode(r.vec24()?)?;
        let landmark_id = r.u32()?;
        let index = r.u32()?;
        let n = r.u8()? as usize;
        if n > 32 {
            return Err(Error::Decode("inclusion proof length"));
        }
        let mut path = Vec::with_capacity(n);
        for _ in 0..n {
            path.push(r.fixed::<HASH_LEN>()?);
        }
        Ok(MtcCertificate {
            assertion,
            landmark_id,
            proof: InclusionProof { index, path },
        })
    }

    /// Bytes of the proof on the wire: landmark id, index, length and path.
    pub fn proof_wire_bytes(&self) -> usize {
        4 + 4 + 1 + HASH_LEN * self.proof.path.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_leaf_proves_inclusion() {
        for n in [1usize, 2, 3, 5, 8, 13] {
            let leaves: Vec<Vec<u8>> = (0..n).map(|i| vec![i as u8; 3]).collect();
            let tree = MerkleTree::build(&leaves);
            for (i, leaf) in leaves.iter().enumerate() {
                let p = tree.proof(i);
                assert!(verify_inclusion(&tree.root(), leaf, &p), "n={n} i={i}");
                assert!(!verify_inclusion(&tree.root(), b"other", &p));
            }
        }
    }

    #[test]
    fn a_proof_for_one_index_fails_at_another() {
        let leaves: Vec<Vec<u8>> = (0..8u8).map(|i| vec![i]).collect();
        let tree = MerkleTree::build(&leaves);
        let mut p = tree.proof(3);
        p.index = 2;
        assert!(!verify_inclusion(&tree.root(), &leaves[3], &p));
    }

    #[test]
    fn depth_grows_with_the_batch() {
        let leaves: Vec<Vec<u8>> = (0..1000u32).map(|i| i.to_be_bytes().to_vec()).collect();
        let tree = MerkleTree::build(&leaves);
        assert_eq!(tree.depth(), 10);
    }
}
