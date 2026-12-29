//! Batch signing for CertificateVerify, so a busy server spends one slow
//! signature on a whole batch of handshakes instead of one on each.
//!
//! Tier 4 authenticates with SQIsign-V, whose signing takes a median of 151
//! ms on the study's laptop. A handshake that reaches the signer while it is
//! free signs alone, with the ordinary CertificateVerify, so a quiet server
//! sends and measures exactly what it would without batching. Handshakes that
//! arrive while every signing slot is busy wait for the next signature, which
//! then covers all of them: each waiting transcript becomes a leaf of a
//! Merkle tree, the root is signed once, and every client receives the shared
//! signature with its own place in the tree in a BatchCertificateVerify.
//!
//! The tree is the batch signature of Aguilar-Melchor, Albrecht, Bailleux,
//! Bindel, Howe, Hülsing, Joseph and Manzano, "Batch Signatures, Revisited"
//! (CT-RSA 2024, <https://eprint.iacr.org/2023/492>), which proves it
//! unforgeable and weakly private, instantiated with SHA3-512. A fresh
//! random identifier and the position of every node enter each hash, every
//! leaf mixes in its own random value so a client learns nothing about the
//! other transcripts in its batch, and the identifier, root and tree size
//! are signed together under a context no other Caltrop signature uses. The
//! busy-signer queue follows David Benjamin's batch signing draft for TLS 1.3
//! (draft-ietf-tls-batch-signing-00).

use crate::alg::{self, SigAlg, SigKeyPair};
use crate::error::{Error, Result};
use crate::hash::{sha3_512, Hash, HASH_LEN};
use crate::messages::{batch_certificate_verify_content, certificate_verify_content};
use rand::CryptoRng;
use std::collections::{HashMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

/// Bytes of the tree identifier and of each leaf's random value.
pub const NONCE_LEN: usize = 32;
/// Most handshakes one signature covers, so a path never passes six hashes.
pub const MAX_BATCH: usize = 64;
/// Longest path a batch of [`MAX_BATCH`] needs.
pub const MAX_PATH: usize = MAX_BATCH.trailing_zeros() as usize;

const LABEL: &[u8] = b"caltrop batch v1";

/// One handshake's place in a signed batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchProof {
    /// Random identifier of the tree, signed with its root.
    pub id: [u8; NONCE_LEN],
    /// Leaves in the tree: a power of two from 2 to [`MAX_BATCH`].
    pub size: u16,
    /// This handshake's leaf.
    pub index: u16,
    /// The random value mixed into this handshake's leaf.
    pub nonce: [u8; NONCE_LEN],
    /// Sibling hashes from the leaf up to the root.
    pub path: Vec<Hash>,
}

impl BatchProof {
    /// Whether the size, index and path length fit together.
    pub fn well_formed(&self) -> bool {
        let size = usize::from(self.size);
        (2..=MAX_BATCH).contains(&size)
            && size.is_power_of_two()
            && usize::from(self.index) < size
            && self.path.len() == size.trailing_zeros() as usize
    }

    /// Bytes this proof adds to a CertificateVerify on the wire.
    pub fn wire_len(&self) -> usize {
        NONCE_LEN + 2 + 2 + NONCE_LEN + 1 + self.path.len() * HASH_LEN
    }
}

fn leaf_hash(id: &[u8; NONCE_LEN], index: u16, nonce: &[u8; NONCE_LEN], th: &Hash) -> Hash {
    sha3_512(&[
        LABEL,
        id,
        &[0x00],
        &u32::from(index).to_be_bytes(),
        nonce,
        th,
    ])
}

fn node_hash(id: &[u8; NONCE_LEN], level: u8, index: u32, left: &Hash, right: &Hash) -> Hash {
    sha3_512(&[LABEL, id, &[0x01, level], &index.to_be_bytes(), left, right])
}

/// The root that `proof` leads to from a transcript hash, or `None` when
/// the proof's shape is impossible.
pub fn root_of(proof: &BatchProof, transcript_hash: &Hash) -> Option<Hash> {
    if !proof.well_formed() {
        return None;
    }
    let mut at = u32::from(proof.index);
    let mut h = leaf_hash(&proof.id, proof.index, &proof.nonce, transcript_hash);
    for (below, sibling) in proof.path.iter().enumerate() {
        let level = u8::try_from(below + 1).ok()?;
        h = if at & 1 == 0 {
            node_hash(&proof.id, level, at >> 1, &h, sibling)
        } else {
            node_hash(&proof.id, level, at >> 1, sibling, &h)
        };
        at >>= 1;
    }
    Some(h)
}

/// Every level of a full tree, leaves first and the root last.
struct Tree(Vec<Vec<Hash>>);

impl Tree {
    fn build(id: &[u8; NONCE_LEN], leaves: Vec<Hash>) -> Tree {
        let mut levels = vec![leaves];
        while let Some(below) = levels.last().filter(|l| l.len() > 1) {
            let level =
                u8::try_from(levels.len()).expect("a batch tree is at most six levels high");
            let up = below
                .chunks_exact(2)
                .zip(0u32..)
                .map(|(pair, j)| node_hash(id, level, j, &pair[0], &pair[1]))
                .collect();
            levels.push(up);
        }
        Tree(levels)
    }

    fn root(&self) -> Hash {
        self.0.last().expect("a tree has a root")[0]
    }

    fn path(&self, mut index: usize) -> Vec<Hash> {
        let mut path = Vec::with_capacity(self.0.len() - 1);
        for level in &self.0[..self.0.len() - 1] {
            path.push(level[index ^ 1]);
            index >>= 1;
        }
        path
    }
}

/// What a server's signer returns for one handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerSignature {
    /// An ordinary CertificateVerify signature over this handshake alone.
    Single(Vec<u8>),
    /// A signature shared by a batch, with this handshake's proof.
    Batch {
        signature: Arc<Vec<u8>>,
        proof: BatchProof,
    },
}

/// Makes the server's CertificateVerify signature. The server asks once per
/// signing handshake; an implementation may let handshakes share one.
pub trait CvSigner: Send + Sync + std::fmt::Debug {
    fn sign(
        &self,
        key: &SigKeyPair,
        transcript_hash: &Hash,
        rng: &mut dyn CryptoRng,
    ) -> Result<ServerSignature>;
}

/// Runs a wait so that a scheduler of heavy work can count the waiting
/// thread as idle meanwhile; the transport passes its lane's hook.
pub type IdleHook = fn(&mut dyn FnMut());

fn wait_in_place(wait: &mut dyn FnMut()) {
    wait()
}

#[derive(Debug, Default)]
struct KeyQueue {
    signing: usize,
    waiting: VecDeque<(u64, Hash)>,
}

#[derive(Debug, Default)]
struct Queues {
    next_ticket: u64,
    generation: u64,
    keys: HashMap<Vec<u8>, KeyQueue>,
    done: HashMap<u64, Result<ServerSignature>>,
}

/// Signatures made, handshakes they covered and the largest batch so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BatchTotals {
    pub signatures: u64,
    pub handshakes: u64,
    pub largest: u64,
}

/// A [`CvSigner`] that lets handshakes reaching a busy signer share the
/// next signature.
#[derive(Debug)]
pub struct Batcher {
    algs: Vec<SigAlg>,
    signers: usize,
    idle: IdleHook,
    queues: Mutex<Queues>,
    changed: Condvar,
    signatures: AtomicU64,
    handshakes: AtomicU64,
    largest: AtomicU64,
}

impl Batcher {
    /// Batches signatures made with `algs`, with at most `signers`
    /// signatures under way at once for each key. Zero signers turns
    /// batching off, and other algorithms always sign alone.
    pub fn new(algs: &[SigAlg], signers: usize) -> Batcher {
        Batcher {
            algs: algs.to_vec(),
            signers,
            idle: wait_in_place,
            queues: Mutex::new(Queues::default()),
            changed: Condvar::new(),
            signatures: AtomicU64::new(0),
            handshakes: AtomicU64::new(0),
            largest: AtomicU64::new(0),
        }
    }

    /// Waits through `idle`, so a transport can lend the waiting thread's
    /// share of the processor to other work.
    pub fn with_idle(mut self, idle: IdleHook) -> Batcher {
        self.idle = idle;
        self
    }

    pub fn signers(&self) -> usize {
        self.signers
    }

    pub fn totals(&self) -> BatchTotals {
        BatchTotals {
            signatures: self.signatures.load(Ordering::Relaxed),
            handshakes: self.handshakes.load(Ordering::Relaxed),
            largest: self.largest.load(Ordering::Relaxed),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Queues> {
        // A poisoned lock means a signer panicked, which `lead` already
        // turned into errors for its batch; the queues are still consistent.
        self.queues.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn count(&self, handshakes: usize) {
        let n = handshakes as u64;
        self.signatures.fetch_add(1, Ordering::Relaxed);
        self.handshakes.fetch_add(n, Ordering::Relaxed);
        self.largest.fetch_max(n, Ordering::Relaxed);
    }

    /// Signs one batch, turning a panic inside a signing library into an
    /// error for everyone in it rather than a stuck queue.
    fn lead(
        &self,
        key: &SigKeyPair,
        batch: &[(u64, Hash)],
        rng: &mut dyn CryptoRng,
    ) -> Vec<Result<ServerSignature>> {
        self.count(batch.len());
        match catch_unwind(AssertUnwindSafe(|| sign_batch(key, batch, rng))) {
            Ok(results) => results,
            Err(_) => batch
                .iter()
                .map(|_| Err(Error::SigningFailed("batch")))
                .collect(),
        }
    }
}

/// Signs a batch: alone with the ordinary content when it holds one
/// handshake, otherwise over the root of a fresh tree.
pub fn sign_batch(
    key: &SigKeyPair,
    batch: &[(u64, Hash)],
    rng: &mut dyn CryptoRng,
) -> Vec<Result<ServerSignature>> {
    if let [(_, th)] = batch {
        return vec![
            alg::sign(&key.secret, &certificate_verify_content(th)).map(ServerSignature::Single)
        ];
    }
    let size = batch.len().next_power_of_two();
    let mut id = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut id);
    let mut nonces = Vec::with_capacity(batch.len());
    let mut leaves = Vec::with_capacity(size);
    for ((_, th), index) in batch.iter().zip(0u16..) {
        let mut nonce = [0u8; NONCE_LEN];
        rng.fill_bytes(&mut nonce);
        leaves.push(leaf_hash(&id, index, &nonce, th));
        nonces.push(nonce);
    }
    // Unused places get random values, which no transcript can open.
    while leaves.len() < size {
        let mut filler = [0u8; HASH_LEN];
        rng.fill_bytes(&mut filler);
        leaves.push(filler);
    }
    let tree = Tree::build(&id, leaves);
    let size = u16::try_from(size).expect("a batch has at most 64 leaves");
    let content = batch_certificate_verify_content(&id, size, &tree.root());
    match alg::sign(&key.secret, &content) {
        Ok(sig) => {
            let signature = Arc::new(sig);
            nonces
                .into_iter()
                .zip(0u16..)
                .map(|(nonce, index)| {
                    Ok(ServerSignature::Batch {
                        signature: Arc::clone(&signature),
                        proof: BatchProof {
                            id,
                            size,
                            index,
                            nonce,
                            path: tree.path(usize::from(index)),
                        },
                    })
                })
                .collect()
        }
        Err(e) => batch.iter().map(|_| Err(e.clone())).collect(),
    }
}

impl CvSigner for Batcher {
    fn sign(
        &self,
        key: &SigKeyPair,
        transcript_hash: &Hash,
        rng: &mut dyn CryptoRng,
    ) -> Result<ServerSignature> {
        if self.signers == 0 || !self.algs.contains(&key.alg) {
            self.count(1);
            let content = certificate_verify_content(transcript_hash);
            return Ok(ServerSignature::Single(alg::sign(&key.secret, &content)?));
        }
        let ticket = {
            let mut q = self.lock();
            let t = q.next_ticket;
            q.next_ticket += 1;
            q.keys
                .entry(key.public.clone())
                .or_default()
                .waiting
                .push_back((t, *transcript_hash));
            t
        };
        loop {
            let seen = {
                let mut q = self.lock();
                if let Some(result) = q.done.remove(&ticket) {
                    return result;
                }
                let k = q
                    .keys
                    .get_mut(&key.public)
                    .expect("a waiting ticket keeps its queue");
                if k.signing < self.signers && !k.waiting.is_empty() {
                    // A free slot: sign whatever is waiting, oldest first.
                    let take = k.waiting.len().min(MAX_BATCH);
                    let batch: Vec<(u64, Hash)> = k.waiting.drain(..take).collect();
                    k.signing += 1;
                    drop(q);
                    let results = self.lead(key, &batch, rng);
                    let mut q = self.lock();
                    if let Some(k) = q.keys.get_mut(&key.public) {
                        k.signing -= 1;
                    }
                    for ((t, _), r) in batch.iter().zip(results) {
                        q.done.insert(*t, r);
                    }
                    q.generation += 1;
                    drop(q);
                    self.changed.notify_all();
                    continue;
                }
                q.generation
            };
            // Every slot is busy, or this ticket is in a batch being signed:
            // wait, as idle, for the next batch to finish.
            (self.idle)(&mut || {
                let mut q = self.lock();
                while q.generation == seen {
                    q = self.changed.wait(q).unwrap_or_else(PoisonError::into_inner);
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng as _;

    fn transcripts(n: u8) -> Vec<(u64, Hash)> {
        (0..n).map(|i| (u64::from(i), sha3_512(&[&[i]]))).collect()
    }

    #[test]
    fn every_member_of_a_batch_verifies_and_only_its_own_transcript_does() {
        let mut rng = StdRng::seed_from_u64(1);
        let key = alg::sig_keygen(SigAlg::MlDsa87, &mut rng);
        for n in [2u8, 3, 5, 8, 33, 64] {
            let batch = transcripts(n);
            let results = sign_batch(&key, &batch, &mut rng);
            for ((_, th), r) in batch.iter().zip(&results) {
                let ServerSignature::Batch { signature, proof } = r.as_ref().unwrap() else {
                    panic!("a batch of {n} signs a tree");
                };
                assert!(proof.well_formed());
                assert_eq!(usize::from(proof.size), usize::from(n).next_power_of_two());
                let root = root_of(proof, th).unwrap();
                let content = batch_certificate_verify_content(&proof.id, proof.size, &root);
                alg::verify(key.alg, &key.public, &content, signature, "batch").unwrap();
                // Another member's transcript leads to a different root.
                let other = &batch[(usize::from(proof.index) + 1) % batch.len()].1;
                let wrong = root_of(proof, other).unwrap();
                let content = batch_certificate_verify_content(&proof.id, proof.size, &wrong);
                assert!(alg::verify(key.alg, &key.public, &content, signature, "batch").is_err());
            }
        }
    }

    #[test]
    fn one_handshake_signs_the_ordinary_content() {
        let mut rng = StdRng::seed_from_u64(2);
        let key = alg::sig_keygen(SigAlg::MlDsa87, &mut rng);
        let batch = transcripts(1);
        let ServerSignature::Single(sig) = sign_batch(&key, &batch, &mut rng).remove(0).unwrap()
        else {
            panic!("a lone handshake signs alone");
        };
        let content = certificate_verify_content(&batch[0].1);
        alg::verify(key.alg, &key.public, &content, &sig, "single").unwrap();
    }

    #[test]
    fn a_proof_with_any_field_changed_leads_elsewhere_or_nowhere() {
        let mut rng = StdRng::seed_from_u64(3);
        let key = alg::sig_keygen(SigAlg::MlDsa87, &mut rng);
        let batch = transcripts(8);
        let ServerSignature::Batch { proof, .. } =
            sign_batch(&key, &batch, &mut rng).remove(2).unwrap()
        else {
            panic!("a batch signs a tree");
        };
        let th = &batch[2].1;
        let good = root_of(&proof, th).unwrap();
        let mut changed = Vec::new();
        let mut p = proof.clone();
        p.id[0] ^= 1;
        changed.push(p);
        let mut p = proof.clone();
        p.nonce[31] ^= 1;
        changed.push(p);
        let mut p = proof.clone();
        p.index = 3;
        changed.push(p);
        let mut p = proof.clone();
        p.path[1][0] ^= 1;
        changed.push(p);
        let mut p = proof.clone();
        p.path.swap(0, 2);
        changed.push(p);
        for p in &changed {
            assert_ne!(root_of(p, th), Some(good));
        }
        // Shapes that cannot exist are refused outright.
        for (size, index, len) in [
            (8u16, 8u16, 3usize),
            (6, 0, 3),
            (8, 0, 2),
            (128, 0, 7),
            (1, 0, 0),
        ] {
            let mut p = proof.clone();
            p.size = size;
            p.index = index;
            p.path.resize(len, [0u8; HASH_LEN]);
            assert!(!p.well_formed());
            assert_eq!(root_of(&p, th), None);
        }
    }

    #[test]
    fn handshakes_that_find_the_signer_busy_share_one_signature() {
        use std::sync::Barrier;
        let mut rng = StdRng::seed_from_u64(4);
        let key = Arc::new(alg::sig_keygen(SigAlg::MlDsa87, &mut rng));
        let batcher = Arc::new(Batcher::new(&[SigAlg::MlDsa87], 1));
        // Hold the only signing slot so every handshake below has to wait.
        {
            let mut q = batcher.lock();
            q.keys.entry(key.public.clone()).or_default().signing = 1;
        }
        let n = 12u8;
        let start = Arc::new(Barrier::new(usize::from(n)));
        let threads: Vec<_> = (0..n)
            .map(|i| {
                let (b, k, s) = (Arc::clone(&batcher), Arc::clone(&key), Arc::clone(&start));
                std::thread::spawn(move || {
                    let th = sha3_512(&[&[i]]);
                    s.wait();
                    let mut rng = StdRng::seed_from_u64(100 + u64::from(i));
                    (th, b.sign(&k, &th, &mut rng).unwrap())
                })
            })
            .collect();
        // Release the slot once all twelve are queued.
        loop {
            let queued = batcher.lock().keys[&key.public].waiting.len();
            if queued == usize::from(n) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        {
            let mut q = batcher.lock();
            q.keys.get_mut(&key.public).unwrap().signing = 0;
            q.generation += 1;
        }
        batcher.changed.notify_all();
        let mut signatures = std::collections::HashSet::new();
        for t in threads {
            let (th, r) = t.join().unwrap();
            let ServerSignature::Batch { signature, proof } = r else {
                panic!("a queued handshake joins the batch");
            };
            let root = root_of(&proof, &th).unwrap();
            let content = batch_certificate_verify_content(&proof.id, proof.size, &root);
            alg::verify(key.alg, &key.public, &content, &signature, "batch").unwrap();
            signatures.insert(signature.to_vec());
        }
        assert_eq!(signatures.len(), 1, "twelve handshakes, one signature");
        assert_eq!(
            batcher.totals(),
            BatchTotals {
                signatures: 1,
                handshakes: 12,
                largest: 12
            }
        );
    }

    #[test]
    fn a_free_signer_and_an_unbatched_algorithm_both_sign_alone() {
        let mut rng = StdRng::seed_from_u64(5);
        let key = alg::sig_keygen(SigAlg::MlDsa87, &mut rng);
        let th = sha3_512(&[b"lone"]);
        for batcher in [
            Batcher::new(&[SigAlg::MlDsa87], 2),
            Batcher::new(&[SigAlg::SqisignV], 2),
            Batcher::new(&[SigAlg::MlDsa87], 0),
        ] {
            let r = batcher.sign(&key, &th, &mut rng).unwrap();
            assert!(matches!(r, ServerSignature::Single(_)));
        }
    }
}
