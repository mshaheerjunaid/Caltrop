//! Errors raised while building or checking a Caltrop handshake.

use std::fmt;

/// Every way a handshake can fail. Variants carry short static context so a
/// failing test or a log line says which check fired.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A message or structure could not be parsed.
    Decode(&'static str),
    /// A message of another type arrived where `expected` was required.
    UnexpectedMessage { expected: &'static str, got: u8 },
    /// An algorithm code that this implementation does not know.
    UnknownAlgorithm(u16),
    /// A tier code that this implementation does not know.
    UnknownTier(u8),
    /// A public key had the wrong length or encoding.
    InvalidKey(&'static str),
    /// A ciphertext had the wrong length or encoding.
    InvalidCiphertext(&'static str),
    /// The peer's X448 share is a low-order point, which would make the
    /// shared secret predictable.
    LowOrderPoint,
    /// A signature did not verify.
    BadSignature(&'static str),
    /// A certificate or chain failed a structural or naming check.
    BadCertificate(&'static str),
    /// The server named a landmark the client has not installed.
    UnknownLandmark(u32),
    /// The landmark lacks a signature from a family the tier requires.
    LandmarkFamilies,
    /// A Merkle inclusion proof did not reach the landmark's root.
    BadInclusionProof,
    /// A Finished MAC did not verify.
    BadFinished,
    /// The server supports none of the tiers the client offered.
    NoCommonTier,
    /// The server selected a tier the client never offered.
    TierNotOffered(u8),
    /// The server selected a tier below the client's diversity pin.
    BelowPin { pinned: u8, selected: u8 },
    /// The client offered a tier without sending a key share it needs.
    MissingKeyShare(u16),
    /// The server has no credential for the selected tier.
    MissingCredential(&'static str),
    /// An API call arrived in the wrong state.
    WrongState(&'static str),
    /// The certificate names a different server than the client asked for.
    NameMismatch,
    /// A signing operation failed inside the scheme (negligible in practice).
    SigningFailed(&'static str),
    /// A landmark authority signed two different heads under one id, which
    /// only a compromised or misbehaving authority does.
    LandmarkEquivocation(u32),
    /// A message declared a length above the protocol's limit.
    MessageTooLarge(usize),
    /// An algorithm or tier appeared twice in a list that must be a set.
    Duplicate(u16),
    /// The server name is empty, too long or contains unsafe characters.
    BadServerName,
    /// A ledger or trust bundle is not as its writer left it.
    Integrity(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Decode(what) => write!(f, "could not decode {what}"),
            Error::UnexpectedMessage { expected, got } => {
                write!(f, "expected {expected}, received message type {got}")
            }
            Error::UnknownAlgorithm(code) => write!(f, "unknown algorithm code 0x{code:04x}"),
            Error::UnknownTier(code) => write!(f, "unknown tier code 0x{code:02x}"),
            Error::InvalidKey(alg) => write!(f, "invalid {alg} public key"),
            Error::InvalidCiphertext(alg) => write!(f, "invalid {alg} ciphertext"),
            Error::LowOrderPoint => write!(f, "X448 share is a low-order point"),
            Error::BadSignature(what) => write!(f, "signature check failed on {what}"),
            Error::BadCertificate(what) => write!(f, "certificate check failed: {what}"),
            Error::UnknownLandmark(id) => write!(f, "landmark {id} is not installed"),
            Error::LandmarkFamilies => {
                write!(
                    f,
                    "landmark is not signed by every family the tier requires"
                )
            }
            Error::BadInclusionProof => write!(f, "inclusion proof does not match the landmark"),
            Error::BadFinished => write!(f, "Finished MAC did not verify"),
            Error::NoCommonTier => write!(f, "no tier in common"),
            Error::TierNotOffered(code) => write!(
                f,
                "server selected tier 0x{code:02x}, which was not offered"
            ),
            Error::BelowPin { pinned, selected } => write!(
                f,
                "server selected strength {selected}, below the pinned strength {pinned}"
            ),
            Error::MissingKeyShare(code) => {
                write!(f, "missing key share for algorithm 0x{code:04x}")
            }
            Error::MissingCredential(what) => write!(f, "server has no credential for {what}"),
            Error::WrongState(what) => write!(f, "call made in the wrong state: {what}"),
            Error::SigningFailed(alg) => write!(f, "{alg} signing failed"),
            Error::LandmarkEquivocation(id) => {
                write!(f, "landmark {id} was signed twice with different contents")
            }
            Error::MessageTooLarge(n) => write!(f, "message of {n} bytes exceeds the limit"),
            Error::Duplicate(code) => write!(f, "code 0x{code:04x} appears twice"),
            Error::BadServerName => write!(f, "server name is not a safe hostname"),
            Error::NameMismatch => write!(f, "certificate subject does not match the server name"),
            Error::Integrity(what) => f.write_str(what),
        }
    }
}

impl std::error::Error for Error {}

/// How seriously a failure should be taken by whoever reads the ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Ordinary incompatibility.
    Notice,
    /// Malformed or unacceptable input that may be a bug or a probe.
    Warning,
    /// Consistent only with an active attacker or a misbehaving authority.
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Notice => "notice",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
}

impl Error {
    /// What a failure suggests about the path to the server. A downgrade
    /// below the pin, a transcript that no longer matches, or an authority
    /// that equivocates cannot happen between honest parties, so those are
    /// raised as critical alarms and written to the sealed ledger.
    pub fn alarm(&self) -> (Severity, &'static str) {
        match self {
            Error::BelowPin { .. } => (Severity::Critical, "downgrade below the diversity pin"),
            Error::TierNotOffered(_) => (
                Severity::Critical,
                "server selected a tier the client never offered",
            ),
            Error::BadSignature("CertificateVerify") | Error::BadFinished => (
                Severity::Critical,
                "transcript mismatch, consistent with tampering in transit",
            ),
            Error::LandmarkEquivocation(_) => (
                Severity::Critical,
                "landmark authority signed two different heads",
            ),
            Error::LandmarkFamilies => (
                Severity::Critical,
                "landmark lacks a signature family the tier requires",
            ),
            Error::NameMismatch
            | Error::BadCertificate(_)
            | Error::BadInclusionProof
            | Error::UnknownLandmark(_)
            | Error::BadSignature(_) => (Severity::Warning, "certificate rejected"),
            Error::Decode(_)
            | Error::UnexpectedMessage { .. }
            | Error::MessageTooLarge(_)
            | Error::Duplicate(_)
            | Error::BadServerName
            | Error::UnknownAlgorithm(_)
            | Error::UnknownTier(_)
            | Error::InvalidKey(_)
            | Error::InvalidCiphertext(_)
            | Error::LowOrderPoint
            | Error::MissingKeyShare(_) => (Severity::Warning, "malformed handshake message"),
            Error::Integrity(_) => (Severity::Warning, "altered file"),
            Error::NoCommonTier | Error::MissingCredential(_) => {
                (Severity::Notice, "no tier in common")
            }
            Error::WrongState(_) | Error::SigningFailed(_) => {
                (Severity::Notice, "local handshake failure")
            }
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
