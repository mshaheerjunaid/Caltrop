//! Published sizes for every algorithm Caltrop uses, the six tiers built
//! from them, and the break analysis that says which guarantees survive when a
//! set of mathematical families falls.
//!
//! Every scheme runs at its strongest standard parameter set: NIST security
//! category 5 for each post-quantum scheme and X448 for the elliptic curve.
//! Every size below is copied from the primary source named beside it, and
//! `caltrop-core` checks each one against the implementation it links. The
//! tests at the bottom pin the per-tier byte totals that the paper quotes, so
//! a silent edit to any size breaks the tests before it reaches a table.

use std::fmt;

/// The mathematical families Caltrop draws on.
///
/// One dependency between them is modelled explicitly: an attack that solves
/// plain (unstructured) LWE is treated as also breaking module lattices,
/// because a module-LWE instance can be written as a plain LWE instance with a
/// structured matrix. The converse is not assumed, which is the whole reason
/// FrodoKEM is in the registry. Treating the dependency this way can only
/// make Caltrop's survival claims weaker, never stronger.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Family {
    /// Module lattices (ML-KEM, ML-DSA).
    Lattice,
    /// Quasi-cyclic codes (HQC).
    Code,
    /// Hash functions only (SLH-DSA over SHA-2).
    Hash,
    /// Elliptic curves (X448), which a quantum computer breaks.
    EllipticCurve,
    /// Plain LWE over unstructured lattices (FrodoKEM).
    PlainLwe,
    /// Multivariate quadratic maps (UOV).
    Multivariate,
    /// Isogenies between supersingular curves and quaternion orders (SQIsign).
    Isogeny,
    /// AES used as a one-way function (FAEST).
    Aes,
}

impl Family {
    /// All families in bit order.
    pub const ALL: [Family; 8] = [
        Family::Lattice,
        Family::Code,
        Family::Hash,
        Family::EllipticCurve,
        Family::PlainLwe,
        Family::Multivariate,
        Family::Isogeny,
        Family::Aes,
    ];

    /// Families a quantum computer does not break, in bit order.
    pub const POST_QUANTUM: [Family; 7] = [
        Family::Lattice,
        Family::Code,
        Family::Hash,
        Family::PlainLwe,
        Family::Multivariate,
        Family::Isogeny,
        Family::Aes,
    ];

    /// Three-letter tag shared with the ProVerif models.
    pub fn tag(self) -> &'static str {
        match self {
            Family::Lattice => "LAT",
            Family::Code => "COD",
            Family::Hash => "HSH",
            Family::EllipticCurve => "ECC",
            Family::PlainLwe => "LWE",
            Family::Multivariate => "MVQ",
            Family::Isogeny => "ISO",
            Family::Aes => "AES",
        }
    }

    pub fn from_tag(tag: &str) -> Option<Family> {
        Family::ALL.into_iter().find(|f| f.tag() == tag)
    }

    /// Bit used when a set of families is packed into a `u8`.
    pub fn bit(self) -> u8 {
        match self {
            Family::Lattice => 1,
            Family::Code => 2,
            Family::Hash => 4,
            Family::EllipticCurve => 8,
            Family::PlainLwe => 16,
            Family::Multivariate => 32,
            Family::Isogeny => 64,
            Family::Aes => 128,
        }
    }
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Family::Lattice => "module lattice",
            Family::Code => "code",
            Family::Hash => "hash",
            Family::EllipticCurve => "elliptic curve",
            Family::PlainLwe => "plain LWE",
            Family::Multivariate => "multivariate",
            Family::Isogeny => "isogeny",
            Family::Aes => "AES",
        };
        f.write_str(name)
    }
}

/// A set of families packed into one byte, one bit per family.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FamilySet(pub u8);

impl FamilySet {
    pub const EMPTY: FamilySet = FamilySet(0);
    /// The four families of Tiers 0 to 3.
    pub const CLASSIC: FamilySet = FamilySet(0x0F);
    /// Every family in the registry.
    pub const ALL: FamilySet = FamilySet(0xFF);

    pub fn from_families(families: &[Family]) -> Self {
        FamilySet(families.iter().fold(0u8, |acc, f| acc | f.bit()))
    }

    pub fn contains(self, family: Family) -> bool {
        self.0 & family.bit() != 0
    }

    pub fn insert(&mut self, family: Family) {
        self.0 |= family.bit();
    }

    pub fn union(self, other: FamilySet) -> FamilySet {
        FamilySet(self.0 | other.0)
    }

    /// True when every family in `self` is also in `other`.
    pub fn is_subset_of(self, other: FamilySet) -> bool {
        self.0 & !other.0 == 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn len(self) -> usize {
        self.0.count_ones() as usize
    }

    /// The set after applying the one modelled dependency: a plain-LWE break
    /// also breaks module lattices.
    pub fn closure(self) -> FamilySet {
        let mut out = self;
        if out.contains(Family::PlainLwe) {
            out.insert(Family::Lattice);
        }
        out
    }

    pub fn is_closed(self) -> bool {
        self.closure() == self
    }

    pub fn families(self) -> Vec<Family> {
        Family::ALL
            .iter()
            .copied()
            .filter(|f| self.contains(*f))
            .collect()
    }

    /// Every subset of `universe`, in increasing bit order, empty set first.
    pub fn subsets_of(universe: FamilySet) -> Vec<FamilySet> {
        (0u16..=255)
            .map(|m| FamilySet(m as u8))
            .filter(|s| s.is_subset_of(universe))
            .collect()
    }

    /// Every subset of `universe` that is closed under the modelled
    /// dependency. These are the break scenarios the analysis enumerates.
    pub fn closed_subsets_of(universe: FamilySet) -> Vec<FamilySet> {
        FamilySet::subsets_of(universe)
            .into_iter()
            .filter(|s| s.is_closed())
            .collect()
    }

    /// Short label such as `LAT+HSH`, or `none` for the empty set.
    pub fn label(self) -> String {
        if self.is_empty() {
            return "none".to_string();
        }
        self.families()
            .iter()
            .map(|f| f.tag())
            .collect::<Vec<_>>()
            .join("+")
    }

    /// Parses a label written by [`FamilySet::label`].
    pub fn from_label(label: &str) -> Option<FamilySet> {
        if label == "none" {
            return Some(FamilySet::EMPTY);
        }
        let mut set = FamilySet::EMPTY;
        for tag in label.split('+') {
            set.insert(Family::from_tag(tag)?);
        }
        Some(set)
    }
}

/// Sizes of a key encapsulation mechanism, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KemParams {
    pub name: &'static str,
    pub family: Family,
    pub public_key: usize,
    pub ciphertext: usize,
    pub shared_secret: usize,
    /// True when Caltrop may use a key pair only once (eFrodoKEM).
    pub ephemeral_only: bool,
    pub source: &'static str,
}

/// Sizes of a signature scheme, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigParams {
    pub name: &'static str,
    pub family: Family,
    pub public_key: usize,
    pub signature: usize,
    pub source: &'static str,
}

/// X448 used as a KEM: the public key is the client share and the
/// ciphertext is the server's ephemeral share. X448 is the stronger of the
/// two RFC 7748 functions, at about 224 bits of classical security.
pub const X448: KemParams = KemParams {
    name: "X448",
    family: Family::EllipticCurve,
    public_key: 56,
    ciphertext: 56,
    shared_secret: 56,
    ephemeral_only: false,
    source: "RFC 7748, Section 5",
};

/// ML-KEM-1024, security category 5.
pub const ML_KEM_1024: KemParams = KemParams {
    name: "ML-KEM-1024",
    family: Family::Lattice,
    public_key: 1568,
    ciphertext: 1568,
    shared_secret: 32,
    ephemeral_only: false,
    source: "FIPS 203, Table 3",
};

/// HQC-5 (formerly HQC-256) as specified on 22 August 2025, category 5.
pub const HQC_5: KemParams = KemParams {
    name: "HQC-5",
    family: Family::Code,
    public_key: 7237,
    ciphertext: 14421,
    shared_secret: 32,
    ephemeral_only: false,
    source: "HQC specification 2025-08-22; hqc-kem 0.1.0-rc.2",
};

/// eFrodoKEM-1344-SHAKE: plain LWE with n = 1344, category 5, the ephemeral
/// variant without the salt. ISO/IEC 18033-2:2006/Amd 2:2026 standardises
/// FrodoKEM. A key pair of the ephemeral variant may serve only a few
/// encapsulations, and Caltrop makes a fresh one for each. BSI recommends
/// FrodoKEM at this level for long-term confidentiality.
pub const EFRODO_1344_SHAKE: KemParams = KemParams {
    name: "eFrodoKEM-1344-SHAKE",
    family: Family::PlainLwe,
    public_key: 21520,
    ciphertext: 21632,
    shared_secret: 32,
    ephemeral_only: true,
    source: "FrodoKEM specification (ISO/IEC 18033-2:2006/Amd 2:2026); frodo-kem-rs 0.10",
};

/// ML-DSA-87, security category 5.
pub const ML_DSA_87: SigParams = SigParams {
    name: "ML-DSA-87",
    family: Family::Lattice,
    public_key: 2592,
    signature: 4627,
    source: "FIPS 204, Table 2",
};

/// SLH-DSA-SHA2-256s, security category 5.
pub const SLH_DSA_SHA2_256S: SigParams = SigParams {
    name: "SLH-DSA-SHA2-256s",
    family: Family::Hash,
    public_key: 64,
    signature: 29792,
    source: "FIPS 205, Table 2",
};

/// SQIsign at NIST level V with the round-3 primes, which replaced the
/// round-2 primes in September 2026.
pub const SQISIGN_V: SigParams = SigParams {
    name: "SQIsign-V",
    family: Family::Isogeny,
    public_key: 169,
    signature: 406,
    source: "SQIsign specification 2026-09-01 (NIST round 3); sqisign-rs 0.7",
};

/// UOV-V in the compressed-public-key format, round-3 parameters
/// (n, m) = (259, 96) over GF(256), category 5.
pub const UOV_V_PKC: SigParams = SigParams {
    name: "UOV-V-pkc",
    family: Family::Multivariate,
    public_key: 446992,
    signature: 275,
    source: "UOV specification v3.0 (NIST round 3); quadric-uov 0.2.4",
};

/// FAEST-256s, whose security reduces to AES-256 as a one-way function.
pub const FAEST_256S: SigParams = SigParams {
    name: "FAEST-256s",
    family: Family::Aes,
    public_key: 48,
    signature: 20696,
    source: "FAEST specification v2.0; faest 0.3",
};

/// Bytes assumed for a landmark Merkle Tree Certificate inclusion proof.
///
/// This is a working estimate and no published size. A proof in a tree of
/// 2^20 entries holds 20 SHA3-512 hashes (1,280 bytes), and 360 bytes are
/// allowed for its encoding. Replace it with the PLANTS working group's
/// encoding once that is fixed.
pub const MTC_PROOF_ESTIMATE: usize = 1640;

/// Tier identifiers used across the code, the spec and the paper.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TierId {
    T0,
    T0m,
    T1,
    T2,
    T3,
    T4,
}

impl TierId {
    pub const ALL: [TierId; 6] = [
        TierId::T0,
        TierId::T0m,
        TierId::T1,
        TierId::T2,
        TierId::T3,
        TierId::T4,
    ];

    pub fn label(self) -> &'static str {
        match self {
            TierId::T0 => "0",
            TierId::T0m => "0m",
            TierId::T1 => "1",
            TierId::T2 => "2",
            TierId::T3 => "3",
            TierId::T4 => "4",
        }
    }

    pub fn from_label(label: &str) -> Option<TierId> {
        TierId::ALL.into_iter().find(|t| t.label() == label)
    }

    /// Wire code point carried in the handshake (private-use range).
    pub fn code(self) -> u8 {
        match self {
            TierId::T0 => 0x00,
            TierId::T0m => 0x01,
            TierId::T1 => 0x10,
            TierId::T2 => 0x20,
            TierId::T3 => 0x30,
            TierId::T4 => 0x40,
        }
    }

    pub fn from_code(code: u8) -> Option<TierId> {
        TierId::ALL.iter().copied().find(|t| t.code() == code)
    }

    /// Ordering used by the diversity pin: a pinned client refuses any tier
    /// whose strength rank is lower than the pinned one.
    pub fn strength_rank(self) -> u8 {
        match self {
            TierId::T0 | TierId::T0m => 0,
            TierId::T1 => 1,
            TierId::T2 => 2,
            TierId::T3 => 3,
            TierId::T4 => 4,
        }
    }
}

impl fmt::Display for TierId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Tier {}", self.label())
    }
}

/// How the server proves its identity in a tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerAuth {
    /// A signing leaf key in a certificate chain with `intermediates` levels
    /// below the root, plus a CertificateVerify signature.
    SignedChain {
        leaf: SigParams,
        ca: SigParams,
        intermediates: usize,
    },
    /// A signing leaf key bound by a landmark Merkle Tree Certificate, plus a
    /// CertificateVerify signature.
    SignedMtc {
        leaf: SigParams,
        landmark_signers: &'static [SigParams],
    },
    /// Static KEM keys in the leaf, bound by a signed certificate chain.
    KemChain {
        static_kems: &'static [KemParams],
        ca: SigParams,
        intermediates: usize,
    },
    /// Static KEM keys in the leaf, bound by a landmark Merkle Tree
    /// Certificate whose tree heads carry one signature per listed scheme.
    KemMtc {
        static_kems: &'static [KemParams],
        landmark_signers: &'static [SigParams],
    },
    /// Static KEM keys and a signing key in one leaf, bound by a landmark
    /// Merkle Tree Certificate. The server proves possession twice, once by
    /// signing the transcript and once by decapsulating, and the client
    /// requires both, so impersonation needs both proofs broken.
    DualProofMtc {
        static_kems: &'static [KemParams],
        leaf: SigParams,
        landmark_signers: &'static [SigParams],
    },
}

impl ServerAuth {
    pub fn static_kems(&self) -> &'static [KemParams] {
        match *self {
            ServerAuth::KemChain { static_kems, .. }
            | ServerAuth::KemMtc { static_kems, .. }
            | ServerAuth::DualProofMtc { static_kems, .. } => static_kems,
            ServerAuth::SignedChain { .. } | ServerAuth::SignedMtc { .. } => &[],
        }
    }

    pub fn leaf(&self) -> Option<SigParams> {
        match *self {
            ServerAuth::SignedChain { leaf, .. }
            | ServerAuth::SignedMtc { leaf, .. }
            | ServerAuth::DualProofMtc { leaf, .. } => Some(leaf),
            ServerAuth::KemChain { .. } | ServerAuth::KemMtc { .. } => None,
        }
    }

    pub fn landmark_signers(&self) -> &'static [SigParams] {
        match *self {
            ServerAuth::SignedMtc {
                landmark_signers, ..
            }
            | ServerAuth::KemMtc {
                landmark_signers, ..
            }
            | ServerAuth::DualProofMtc {
                landmark_signers, ..
            } => landmark_signers,
            ServerAuth::SignedChain { .. } | ServerAuth::KemChain { .. } => &[],
        }
    }

    /// Number of certificates a chain tier sends, or one for an MTC.
    pub fn certificate_count(&self) -> usize {
        match *self {
            ServerAuth::SignedChain { intermediates, .. }
            | ServerAuth::KemChain { intermediates, .. } => 1 + intermediates,
            _ => 1,
        }
    }
}

/// One tier of the Caltrop handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tier {
    pub id: TierId,
    pub description: &'static str,
    pub ephemeral: &'static [KemParams],
    pub auth: ServerAuth,
}

const EPH_BASE: &[KemParams] = &[X448, ML_KEM_1024];
const EPH_CODES: &[KemParams] = &[X448, ML_KEM_1024, HQC_5];
const EPH_DEEP: &[KemParams] = &[X448, ML_KEM_1024, HQC_5, EFRODO_1344_SHAKE];
const STATIC_DIVERSE: &[KemParams] = &[ML_KEM_1024, HQC_5];
const LANDMARK_LATTICE: &[SigParams] = &[ML_DSA_87];
const LANDMARK_DIVERSE: &[SigParams] = &[ML_DSA_87, SLH_DSA_SHA2_256S];
const LANDMARK_DEEP: &[SigParams] = &[
    ML_DSA_87,
    SLH_DSA_SHA2_256S,
    UOV_V_PKC,
    FAEST_256S,
    SQISIGN_V,
];

pub const TIERS: [Tier; 6] = [
    Tier {
        id: TierId::T0,
        description: "X448 and ML-KEM-1024 with an ML-DSA-87 chain",
        ephemeral: EPH_BASE,
        auth: ServerAuth::SignedChain {
            leaf: ML_DSA_87,
            ca: ML_DSA_87,
            intermediates: 1,
        },
    },
    Tier {
        id: TierId::T0m,
        description: "Tier 0 with a landmark Merkle Tree Certificate",
        ephemeral: EPH_BASE,
        auth: ServerAuth::SignedMtc {
            leaf: ML_DSA_87,
            landmark_signers: LANDMARK_LATTICE,
        },
    },
    Tier {
        id: TierId::T1,
        description: "plus HQC-5 in key exchange",
        ephemeral: EPH_CODES,
        auth: ServerAuth::SignedChain {
            leaf: ML_DSA_87,
            ca: ML_DSA_87,
            intermediates: 1,
        },
    },
    Tier {
        id: TierId::T2,
        description: "KEM authentication with an ML-DSA-87 chain",
        ephemeral: EPH_CODES,
        auth: ServerAuth::KemChain {
            static_kems: STATIC_DIVERSE,
            ca: ML_DSA_87,
            intermediates: 1,
        },
    },
    Tier {
        id: TierId::T3,
        description: "KEM authentication with a dual-signed landmark MTC",
        ephemeral: EPH_CODES,
        auth: ServerAuth::KemMtc {
            static_kems: STATIC_DIVERSE,
            landmark_signers: LANDMARK_DIVERSE,
        },
    },
    Tier {
        id: TierId::T4,
        description: "plain-LWE key exchange, a dual proof and a five-family landmark",
        ephemeral: EPH_DEEP,
        auth: ServerAuth::DualProofMtc {
            static_kems: STATIC_DIVERSE,
            leaf: SQISIGN_V,
            landmark_signers: LANDMARK_DEEP,
        },
    },
];

pub fn tier(id: TierId) -> &'static Tier {
    TIERS
        .iter()
        .find(|t| t.id == id)
        .expect("every TierId has a Tier")
}

/// Every KEM and signature scheme the registry defines, for size checks.
pub const ALL_KEMS: [KemParams; 4] = [X448, ML_KEM_1024, HQC_5, EFRODO_1344_SHAKE];
pub const ALL_SIGS: [SigParams; 5] = [
    ML_DSA_87,
    SLH_DSA_SHA2_256S,
    SQISIGN_V,
    UOV_V_PKC,
    FAEST_256S,
];

/// Raw cryptographic bytes in each flight, without any framing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawFlights {
    /// Client key shares in the first flight.
    pub client_first: usize,
    /// Server ciphertexts, keys, signatures and proofs in its first flight.
    pub server_first: usize,
    /// Client KEM ciphertexts sent after the server's first flight.
    pub client_later: usize,
}

fn families_of_kems(kems: &[KemParams]) -> FamilySet {
    FamilySet::from_families(&kems.iter().map(|k| k.family).collect::<Vec<_>>())
}

fn families_of_sigs(sigs: &[SigParams]) -> FamilySet {
    FamilySet::from_families(&sigs.iter().map(|s| s.family).collect::<Vec<_>>())
}

impl Tier {
    /// Sums published sizes into the raw byte table, taking an explicit MTC
    /// proof size so the estimate's influence stays visible.
    pub fn raw_flights_with_proof(&self, mtc_proof: usize) -> RawFlights {
        self.raw_flights_with(mtc_proof, self.ephemeral)
    }

    /// Like [`Tier::raw_flights_with_proof`] with a different ephemeral set,
    /// so a parameter swap can be priced without a new tier.
    pub fn raw_flights_with(&self, mtc_proof: usize, ephemeral: &[KemParams]) -> RawFlights {
        let client_first = ephemeral.iter().map(|k| k.public_key).sum();
        let eph_ct: usize = ephemeral.iter().map(|k| k.ciphertext).sum();
        let static_keys: usize = self.auth.static_kems().iter().map(|k| k.public_key).sum();
        let client_later = self.auth.static_kems().iter().map(|k| k.ciphertext).sum();
        let auth_bytes = match self.auth {
            ServerAuth::SignedChain {
                leaf,
                ca,
                intermediates,
            } => {
                // Leaf key, the issuer's signature on the leaf, each
                // intermediate's key and its issuer's signature, then
                // CertificateVerify by the leaf key.
                let chain =
                    leaf.public_key + ca.signature + intermediates * (ca.public_key + ca.signature);
                chain + leaf.signature
            }
            ServerAuth::SignedMtc { leaf, .. } => leaf.public_key + mtc_proof + leaf.signature,
            ServerAuth::KemChain {
                ca, intermediates, ..
            } => static_keys + ca.signature + intermediates * (ca.public_key + ca.signature),
            ServerAuth::KemMtc { .. } => static_keys + mtc_proof,
            ServerAuth::DualProofMtc { leaf, .. } => {
                static_keys + leaf.public_key + mtc_proof + leaf.signature
            }
        };
        RawFlights {
            client_first,
            server_first: eph_ct + auth_bytes,
            client_later,
        }
    }

    pub fn raw_flights(&self) -> RawFlights {
        self.raw_flights_with_proof(MTC_PROOF_ESTIMATE)
    }

    /// Families whose shared secrets feed the session key.
    pub fn key_exchange_families(&self) -> FamilySet {
        families_of_kems(self.ephemeral).union(families_of_kems(self.auth.static_kems()))
    }

    /// Families that bind the server's key to its name. Forging the binding
    /// needs every one of them broken.
    pub fn binding_families(&self) -> FamilySet {
        match self.auth {
            ServerAuth::SignedChain { ca, .. } | ServerAuth::KemChain { ca, .. } => {
                FamilySet::from_families(&[ca.family])
            }
            ServerAuth::SignedMtc {
                landmark_signers, ..
            }
            | ServerAuth::KemMtc {
                landmark_signers, ..
            }
            | ServerAuth::DualProofMtc {
                landmark_signers, ..
            } => families_of_sigs(landmark_signers),
        }
    }

    /// Families protecting the server's proof of key possession. Recovering
    /// the server's secrets needs every one of them broken.
    pub fn proof_families(&self) -> FamilySet {
        match self.auth {
            ServerAuth::SignedChain { leaf, .. } | ServerAuth::SignedMtc { leaf, .. } => {
                FamilySet::from_families(&[leaf.family])
            }
            ServerAuth::KemChain { static_kems, .. } | ServerAuth::KemMtc { static_kems, .. } => {
                families_of_kems(static_kems)
            }
            ServerAuth::DualProofMtc {
                static_kems, leaf, ..
            } => families_of_kems(static_kems).union(FamilySet::from_families(&[leaf.family])),
        }
    }

    /// Every family that matters to this tier.
    pub fn relevant_families(&self) -> FamilySet {
        self.key_exchange_families()
            .union(self.binding_families())
            .union(self.proof_families())
    }

    /// Expected outcome when every family in `broken` is broken, derived from
    /// first principles. A test compares it with the table that the ProVerif
    /// runner uses. The set is closed under the modelled dependency first.
    pub fn expected(&self, broken: FamilySet) -> Expected {
        let broken = broken.closure();
        let binding_forgeable = self.binding_families().is_subset_of(broken);
        let proof_recoverable = self.proof_families().is_subset_of(broken);
        let authentication = !binding_forgeable && !proof_recoverable;
        let passive_all_known = self.key_exchange_families().is_subset_of(broken);
        // A signed tier's CertificateVerify covers the whole transcript the
        // client confirms. Tier 4's signature covers it only up to the
        // server's certificate, and the client's encapsulations follow, so an
        // attacker who knows every session key can complete the key
        // confirmation on the honest server's signed flight. Agreement on the
        // whole transcript then needs one key-exchange family to survive.
        let signature_covers_all = matches!(
            self.auth,
            ServerAuth::SignedChain { .. } | ServerAuth::SignedMtc { .. }
        );
        // Early data in the KEM tiers leaves before the server has proved
        // anything, so an attacker active in the session can supply the
        // ephemeral half itself, and the data then rests on the server's
        // static KEM keys alone. Tier 4's signature authenticates the
        // ephemeral half before any early data is sent.
        let early_rests_on_static =
            !signature_covers_all && !matches!(self.auth, ServerAuth::DualProofMtc { .. });
        let later_break_early_secrecy = if early_rests_on_static {
            !families_of_kems(self.auth.static_kems()).is_subset_of(broken)
        } else {
            !passive_all_known
        };
        Expected {
            authentication,
            agreement: authentication && (signature_covers_all || !passive_all_known),
            active_secrecy: authentication && !passive_all_known,
            later_break_secrecy: !passive_all_known,
            later_break_early_secrecy,
        }
    }

    /// Count of unordered pairs of distinct post-quantum families whose joint
    /// break this tier survives with every guarantee intact, with a quantum
    /// computer assumed throughout (so elliptic curves are always broken).
    pub fn quantum_pairs_survived(&self) -> (usize, usize) {
        let mut survived = 0;
        let mut total = 0;
        let pq = Family::POST_QUANTUM;
        for i in 0..pq.len() {
            for j in (i + 1)..pq.len() {
                total += 1;
                let b = FamilySet::from_families(&[Family::EllipticCurve, pq[i], pq[j]]);
                if self.expected(b).all_hold() {
                    survived += 1;
                }
            }
        }
        (survived, total)
    }
}

/// Which guarantees survive a given set of broken families.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expected {
    /// The client only accepts when the honest server took part.
    pub authentication: bool,
    /// The client only accepts a transcript, key confirmation included, that
    /// the honest server completed too. This is the property the ProVerif
    /// models check, and it implies `authentication`.
    pub agreement: bool,
    /// The session key stays secret against an attacker who holds the break
    /// during the handshake.
    pub active_secrecy: bool,
    /// The session key stays secret when the break arrives after the session
    /// (harvest now, decrypt later).
    pub later_break_secrecy: bool,
    /// Early data stays secret when the break arrives after the session and
    /// the attacker was active during it. Tiers without early data repeat
    /// `later_break_secrecy` here.
    pub later_break_early_secrecy: bool,
}

impl Expected {
    pub fn all_hold(&self) -> bool {
        self.authentication
            && self.active_secrecy
            && self.later_break_secrecy
            && self.later_break_early_secrecy
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(id: TierId) -> RawFlights {
        tier(id).raw_flights()
    }

    fn set(fs: &[Family]) -> FamilySet {
        FamilySet::from_families(fs)
    }

    #[test]
    fn tier_byte_table_is_the_one_the_paper_quotes() {
        let expect = [
            (TierId::T0, 1624, 20689, 0),
            (TierId::T0m, 1624, 10483, 0),
            (TierId::T1, 8861, 35110, 0),
            (TierId::T2, 8861, 36696, 15989),
            (TierId::T3, 8861, 26490, 15989),
            (TierId::T4, 30381, 48697, 15989),
        ];
        for (id, c, s, l) in expect {
            let r = raw(id);
            assert_eq!(
                (r.client_first, r.server_first, r.client_later),
                (c, s, l),
                "{id}"
            );
        }
    }

    #[test]
    fn every_scheme_is_at_its_strongest_standard_set() {
        let names: Vec<&str> = ALL_KEMS
            .iter()
            .map(|k| k.name)
            .chain(ALL_SIGS.iter().map(|s| s.name))
            .collect();
        assert_eq!(
            names,
            [
                "X448",
                "ML-KEM-1024",
                "HQC-5",
                "eFrodoKEM-1344-SHAKE",
                "ML-DSA-87",
                "SLH-DSA-SHA2-256s",
                "SQIsign-V",
                "UOV-V-pkc",
                "FAEST-256s"
            ]
        );
        for t in TIERS.iter() {
            for k in t.ephemeral.iter().chain(t.auth.static_kems()) {
                assert!(ALL_KEMS.contains(k), "{} in {}", k.name, t.id);
            }
            for g in t.auth.landmark_signers().iter().chain(t.auth.leaf().iter()) {
                assert!(ALL_SIGS.contains(g), "{} in {}", g.name, t.id);
            }
        }
    }

    #[test]
    fn closure_adds_module_lattices_to_a_plain_lwe_break() {
        assert_eq!(
            set(&[Family::PlainLwe]).closure(),
            set(&[Family::PlainLwe, Family::Lattice])
        );
        assert_eq!(set(&[Family::Lattice]).closure(), set(&[Family::Lattice]));
        for s in FamilySet::subsets_of(FamilySet::ALL) {
            assert_eq!(s.closure().closure(), s.closure());
        }
        assert_eq!(FamilySet::closed_subsets_of(FamilySet::ALL).len(), 192);
        assert_eq!(FamilySet::closed_subsets_of(FamilySet::CLASSIC).len(), 16);
    }

    #[test]
    fn single_breaks_match_the_design() {
        for t in TIERS.iter() {
            for f in Family::ALL {
                let e = t.expected(set(&[f]));
                let should_hold = match t.id {
                    TierId::T0 | TierId::T0m | TierId::T1 | TierId::T2 => {
                        !matches!(f, Family::Lattice | Family::PlainLwe)
                    }
                    TierId::T3 | TierId::T4 => true,
                };
                assert_eq!(e.all_hold(), should_hold, "{} against {f}", t.id);
            }
        }
    }

    #[test]
    fn tier2_falls_to_a_lattice_break_through_its_chain() {
        let t2 = tier(TierId::T2);
        let e = t2.expected(set(&[Family::Lattice]));
        assert!(!e.authentication);
        assert!(!e.active_secrecy);
        assert!(e.later_break_secrecy);
    }

    #[test]
    fn tier0_loses_hndl_secrecy_only_when_both_ke_families_fall() {
        let t0 = tier(TierId::T0);
        assert!(t0.expected(set(&[Family::EllipticCurve])).all_hold());
        let ql = set(&[Family::EllipticCurve, Family::Lattice]);
        assert!(!t0.expected(ql).later_break_secrecy);
    }

    #[test]
    fn tier3_falls_when_lattice_and_hash_both_fall() {
        let t3 = tier(TierId::T3);
        assert!(
            !t3.expected(set(&[Family::Lattice, Family::Hash]))
                .authentication
        );
        assert!(
            !t3.expected(set(&[Family::Lattice, Family::Code]))
                .authentication
        );
    }

    /// The design goal of Tier 4: no pair of family breaks, with or without a
    /// quantum computer, lets anyone impersonate the server.
    #[test]
    fn tier4_authentication_survives_every_pair_of_breaks() {
        let t4 = tier(TierId::T4);
        for a in Family::ALL {
            for b in Family::ALL {
                for q in [false, true] {
                    let mut s = set(&[a, b]);
                    if q {
                        s.insert(Family::EllipticCurve);
                    }
                    assert!(t4.expected(s).authentication, "{}", s.label());
                }
            }
        }
    }

    /// With a quantum computer in play, recorded Tier 4 traffic stays secret
    /// unless both plain LWE and codes fall; no other pair opens it.
    #[test]
    fn tier4_recorded_traffic_falls_only_to_plain_lwe_and_codes() {
        let t4 = tier(TierId::T4);
        let pq = Family::POST_QUANTUM;
        for i in 0..pq.len() {
            for j in (i + 1)..pq.len() {
                let s = set(&[Family::EllipticCurve, pq[i], pq[j]]);
                let pair = set(&[pq[i], pq[j]]);
                let opens = pair == set(&[Family::PlainLwe, Family::Code]);
                assert_eq!(!t4.expected(s).later_break_secrecy, opens, "{}", s.label());
            }
        }
        assert_eq!(t4.quantum_pairs_survived(), (20, 21));
        assert_eq!(tier(TierId::T3).quantum_pairs_survived(), (17, 21));
    }

    #[test]
    fn tier_codes_and_labels_round_trip() {
        for id in TierId::ALL {
            assert_eq!(TierId::from_code(id.code()), Some(id));
            assert_eq!(TierId::from_label(id.label()), Some(id));
        }
        for s in FamilySet::subsets_of(FamilySet::ALL) {
            assert_eq!(FamilySet::from_label(&s.label()), Some(s));
        }
    }

    #[test]
    fn only_frodo_is_ephemeral_only() {
        for k in ALL_KEMS {
            assert_eq!(k.ephemeral_only, k.family == Family::PlainLwe, "{}", k.name);
        }
        for t in TIERS.iter() {
            assert!(t.auth.static_kems().iter().all(|k| !k.ephemeral_only));
        }
    }

    /// The ProVerif generator derives its expected outcomes in Python. This
    /// test checks that both derivations agree on every row.
    #[test]
    fn proverif_expectations_agree_with_this_crate() {
        const CSV: &str = include_str!("../../../proverif/expected.csv");
        let mut rows = 0;
        for line in CSV.lines().skip(1) {
            let f: Vec<&str> = line.split(',').collect();
            assert_eq!(f.len(), 5, "malformed row: {line}");
            let id = match f[0] {
                "0" => TierId::T0,
                "1" => TierId::T1,
                "2" => TierId::T2,
                "3" => TierId::T3,
                "4" => TierId::T4,
                other => panic!("unknown tier {other}"),
            };
            let broken = FamilySet::from_label(f[1]).expect("known family tags");
            assert!(broken.is_closed(), "unclosed scenario in row: {line}");
            let e = tier(id).expected(broken);
            let want = match (f[2], f[3]) {
                ("active", "authentication") => e.agreement,
                ("active", "secrecy" | "early_secrecy") => e.active_secrecy,
                ("later", "authentication") => true,
                ("later", "secrecy") => e.later_break_secrecy,
                ("later", "early_secrecy") => e.later_break_early_secrecy,
                other => panic!("unknown property {other:?}"),
            };
            assert_eq!(f[4] == "holds", want, "row: {line}");
            rows += 1;
        }
        // Tiers 0 to 3 over 16 classic subsets, Tier 4 over 192 closed ones.
        assert_eq!(rows, 64 + 64 + 96 + 96 + 192 * 6);
    }

    #[test]
    fn agreement_differs_from_authentication_only_where_secrecy_is_lost() {
        for t in TIERS.iter() {
            for b in FamilySet::subsets_of(FamilySet::ALL) {
                let e = t.expected(b);
                assert!(!e.agreement || e.authentication);
                if e.agreement != e.authentication {
                    assert_eq!(t.id, TierId::T4, "{:?} {}", t.id, b.label());
                    assert!(!e.active_secrecy && !e.later_break_secrecy);
                }
                if e.later_break_early_secrecy != e.later_break_secrecy {
                    assert!(matches!(t.id, TierId::T2 | TierId::T3), "{:?}", t.id);
                }
            }
        }
        // Both static KEM families broken after the session, X448 intact:
        // the main payload survives, the early data does not.
        let b = FamilySet::from_label("LAT+COD").unwrap();
        let e = tier(TierId::T3).expected(b);
        assert!(e.later_break_secrecy && !e.later_break_early_secrecy);
        assert!(tier(TierId::T4).expected(b).later_break_early_secrecy);
        // Every key-exchange family broken, signature and landmark intact.
        let b = FamilySet::from_label("LAT+COD+ECC+LWE").unwrap();
        let e = tier(TierId::T4).expected(b);
        assert!(e.authentication && !e.agreement);
    }

    #[test]
    fn symbolic_tier_zero_covers_its_landmark_variant() {
        for b in FamilySet::subsets_of(FamilySet::ALL) {
            assert_eq!(tier(TierId::T0).expected(b), tier(TierId::T0m).expected(b));
        }
    }

    #[test]
    fn subset_enumeration() {
        let classic = FamilySet::subsets_of(FamilySet::CLASSIC);
        assert_eq!(classic.len(), 16);
        assert_eq!(classic[15].label(), "LAT+COD+HSH+ECC");
        assert_eq!(FamilySet::subsets_of(FamilySet::ALL).len(), 256);
        assert_eq!(tier(TierId::T3).relevant_families(), FamilySet::CLASSIC);
        assert_eq!(tier(TierId::T4).relevant_families(), FamilySet::ALL);
    }
}
