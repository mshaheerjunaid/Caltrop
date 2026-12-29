//! Assertions, signed certificate chains and the client trust store.
//!
//! The encoding is Caltrop's own compact format rather than X.509, so the
//! prototype can count cryptographic bytes exactly. The budget tool adds a
//! stated per-certificate allowance when it estimates X.509 overhead.

use crate::alg::{self, KemAlg, SigAlg, SigKeyPair};
use crate::codec::{Reader, Writer};
use crate::error::{Error, Result};
use crate::mtc::{verify_inclusion, LandmarkHead, MtcCertificate};
use caltrop_params::FamilySet;
use rand::CryptoRng;
use std::collections::HashMap;

/// A public key carried in a certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyEntry {
    Sig { alg: SigAlg, public: Vec<u8> },
    Kem { alg: KemAlg, public: Vec<u8> },
}

impl KeyEntry {
    pub fn code(&self) -> u16 {
        match self {
            KeyEntry::Sig { alg, .. } => alg.code(),
            KeyEntry::Kem { alg, .. } => alg.code(),
        }
    }

    pub fn public(&self) -> &[u8] {
        match self {
            KeyEntry::Sig { public, .. } | KeyEntry::Kem { public, .. } => public,
        }
    }

    fn encode(&self, w: &mut Writer) {
        w.u16(self.code()).vec24(self.public());
    }

    fn decode(r: &mut Reader<'_>) -> Result<KeyEntry> {
        let code = r.u16()?;
        let public = r.vec24()?.to_vec();
        if let Some(alg) = SigAlg::from_code(code) {
            if public.len() != alg.params().public_key {
                return Err(Error::InvalidKey(alg.name()));
            }
            Ok(KeyEntry::Sig { alg, public })
        } else if let Some(alg) = KemAlg::from_code(code) {
            if public.len() != alg.params().public_key {
                return Err(Error::InvalidKey(alg.name()));
            }
            if alg.ephemeral_only() {
                // eFrodoKEM keys must never be reused, so they can never be
                // certified as long-lived server keys.
                return Err(Error::BadCertificate(
                    "ephemeral-only KEM key in a certificate",
                ));
            }
            Ok(KeyEntry::Kem { alg, public })
        } else {
            Err(Error::UnknownAlgorithm(code))
        }
    }
}

/// What a certificate asserts: a subject name and its keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assertion {
    pub subject: String,
    pub keys: Vec<KeyEntry>,
}

impl Assertion {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.vec8(self.subject.as_bytes()).u8(self.keys.len() as u8);
        for k in &self.keys {
            k.encode(&mut w);
        }
        w.into_bytes()
    }

    pub fn decode(bytes: &[u8]) -> Result<Assertion> {
        let mut r = Reader::new(bytes, "assertion");
        let subject = String::from_utf8(r.vec8()?.to_vec())
            .map_err(|_| Error::Decode("assertion subject"))?;
        let n = r.u8()? as usize;
        let mut keys = Vec::with_capacity(n);
        for _ in 0..n {
            keys.push(KeyEntry::decode(&mut r)?);
        }
        r.finish()?;
        Ok(Assertion { subject, keys })
    }

    /// The single signing key, if the assertion carries exactly one.
    pub fn signing_key(&self) -> Option<(SigAlg, &[u8])> {
        let mut found = self.keys.iter().filter_map(|k| match k {
            KeyEntry::Sig { alg, public } => Some((*alg, public.as_slice())),
            KeyEntry::Kem { .. } => None,
        });
        let first = found.next();
        if found.next().is_some() {
            return None;
        }
        first
    }

    pub fn kem_keys(&self) -> Vec<(KemAlg, &[u8])> {
        self.keys
            .iter()
            .filter_map(|k| match k {
                KeyEntry::Kem { alg, public } => Some((*alg, public.as_slice())),
                KeyEntry::Sig { .. } => None,
            })
            .collect()
    }

    /// Bytes of public keys only, for the byte ledger.
    pub fn key_bytes(&self) -> usize {
        self.keys.iter().map(|k| k.public().len()).sum()
    }
}

/// One certificate of a signed chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainCertificate {
    pub assertion: Assertion,
    pub issuer: String,
    pub sig_alg: SigAlg,
    pub signature: Vec<u8>,
}

impl ChainCertificate {
    /// The bytes the issuer signs.
    pub fn to_be_signed(assertion: &Assertion, issuer: &str, sig_alg: SigAlg) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(b"caltrop certificate v1\0")
            .vec24(&assertion.encode())
            .vec8(issuer.as_bytes())
            .u16(sig_alg.code());
        w.into_bytes()
    }

    pub fn tbs(&self) -> Vec<u8> {
        ChainCertificate::to_be_signed(&self.assertion, &self.issuer, self.sig_alg)
    }

    pub fn encode(&self, w: &mut Writer) {
        w.vec24(&self.assertion.encode())
            .vec8(self.issuer.as_bytes())
            .u16(self.sig_alg.code())
            .vec24(&self.signature);
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<ChainCertificate> {
        let assertion = Assertion::decode(r.vec24()?)?;
        let issuer = String::from_utf8(r.vec8()?.to_vec())
            .map_err(|_| Error::Decode("certificate issuer"))?;
        let code = r.u16()?;
        let sig_alg = SigAlg::from_code(code).ok_or(Error::UnknownAlgorithm(code))?;
        let signature = r.vec24()?.to_vec();
        Ok(ChainCertificate {
            assertion,
            issuer,
            sig_alg,
            signature,
        })
    }
}

/// A certificate authority holding one signing key.
pub struct CertificateAuthority {
    pub name: String,
    pub key: SigKeyPair,
}

impl CertificateAuthority {
    pub fn new<R: CryptoRng>(name: &str, alg: SigAlg, rng: &mut R) -> CertificateAuthority {
        CertificateAuthority {
            name: name.to_string(),
            key: alg::sig_keygen(alg, rng),
        }
    }

    pub fn issue(&self, assertion: Assertion) -> Result<ChainCertificate> {
        let tbs = ChainCertificate::to_be_signed(&assertion, &self.name, self.key.alg);
        Ok(ChainCertificate {
            signature: alg::sign(&self.key.secret, &tbs)?,
            assertion,
            issuer: self.name.clone(),
            sig_alg: self.key.alg,
        })
    }

    /// The assertion an issuing CA makes about itself when a parent
    /// certifies it.
    pub fn self_assertion(&self) -> Assertion {
        Assertion {
            subject: self.name.clone(),
            keys: vec![KeyEntry::Sig {
                alg: self.key.alg,
                public: self.key.public.clone(),
            }],
        }
    }
}

/// Leaf first, then each intermediate up to but not including the root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chain {
    pub certificates: Vec<ChainCertificate>,
}

impl Chain {
    pub fn leaf(&self) -> Option<&ChainCertificate> {
        self.certificates.first()
    }
}

/// A landmark the client has verified and installed.
#[derive(Clone, Debug)]
pub struct InstalledLandmark {
    pub head: LandmarkHead,
    /// Families whose signatures on the head verified at install time.
    pub families: FamilySet,
}

/// Roots and landmarks a client trusts.
#[derive(Clone, Debug, Default)]
pub struct TrustStore {
    roots: HashMap<String, (SigAlg, Vec<u8>)>,
    landmarks: HashMap<u32, InstalledLandmark>,
}

impl TrustStore {
    pub fn new() -> TrustStore {
        TrustStore::default()
    }

    pub fn add_root(&mut self, name: &str, alg: SigAlg, public: Vec<u8>) {
        self.roots.insert(name.to_string(), (alg, public));
    }

    /// Verifies every signature on `head` against the authority's keys and
    /// installs it. A head with any failing signature is refused outright.
    pub fn install_landmark(
        &mut self,
        head: LandmarkHead,
        authority_keys: &[(SigAlg, Vec<u8>)],
    ) -> Result<FamilySet> {
        if let Some(existing) = self.landmarks.get(&head.id) {
            if existing.head != head {
                return Err(Error::LandmarkEquivocation(head.id));
            }
        }
        let msg = head.message();
        let mut families = FamilySet::EMPTY;
        let mut seen: Vec<SigAlg> = Vec::with_capacity(head.signatures.len());
        for (alg, sig) in &head.signatures {
            if seen.contains(alg) {
                return Err(Error::Duplicate(alg.code()));
            }
            seen.push(*alg);
            let (_, public) = authority_keys
                .iter()
                .find(|(a, _)| a == alg)
                .ok_or(Error::BadCertificate("landmark signer unknown"))?;
            alg::verify(*alg, public, &msg, sig, "landmark head")?;
            families.insert(alg.family());
        }
        self.landmarks
            .insert(head.id, InstalledLandmark { head, families });
        Ok(families)
    }

    pub fn landmark(&self, id: u32) -> Option<&InstalledLandmark> {
        self.landmarks.get(&id)
    }

    /// Checks every signature up to a trusted root and the leaf's name, and
    /// returns the leaf assertion. Assertions carry no issuing constraint, so
    /// the caller has to fix the chain's length, as `Client` does per tier.
    pub fn verify_chain<'c>(&self, chain: &'c Chain, server_name: &str) -> Result<&'c Assertion> {
        let certs = &chain.certificates;
        if certs.is_empty() || certs.len() > 4 {
            return Err(Error::BadCertificate("chain length"));
        }
        for (i, cert) in certs.iter().enumerate() {
            let (issuer_alg, issuer_key): (SigAlg, &[u8]) = if i + 1 < certs.len() {
                let parent = &certs[i + 1];
                if parent.assertion.subject != cert.issuer {
                    return Err(Error::BadCertificate("issuer name"));
                }
                parent
                    .assertion
                    .signing_key()
                    .ok_or(Error::BadCertificate("issuer has no signing key"))?
            } else {
                let (alg, key) = self
                    .roots
                    .get(&cert.issuer)
                    .ok_or(Error::BadCertificate("unknown root"))?;
                (*alg, key.as_slice())
            };
            if cert.sig_alg != issuer_alg {
                return Err(Error::BadCertificate("signature algorithm"));
            }
            alg::verify(
                issuer_alg,
                issuer_key,
                &cert.tbs(),
                &cert.signature,
                "certificate",
            )?;
        }
        let leaf = &certs[0].assertion;
        if leaf.subject != server_name {
            return Err(Error::NameMismatch);
        }
        Ok(leaf)
    }

    /// Checks an MTC against an installed landmark whose signers cover every
    /// family in `required`.
    pub fn verify_mtc<'c>(
        &self,
        cert: &'c MtcCertificate,
        server_name: &str,
        required: FamilySet,
    ) -> Result<&'c Assertion> {
        let lm = self
            .landmarks
            .get(&cert.landmark_id)
            .ok_or(Error::UnknownLandmark(cert.landmark_id))?;
        if !required.is_subset_of(lm.families) {
            return Err(Error::LandmarkFamilies);
        }
        if cert.proof.index >= lm.head.tree_size {
            return Err(Error::BadInclusionProof);
        }
        if !verify_inclusion(&lm.head.root, &cert.assertion.encode(), &cert.proof) {
            return Err(Error::BadInclusionProof);
        }
        if cert.assertion.subject != server_name {
            return Err(Error::NameMismatch);
        }
        Ok(&cert.assertion)
    }
}
