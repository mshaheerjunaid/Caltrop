//! Algorithm codes and the operations Caltrop needs from each scheme.
//!
//! Every scheme runs at its strongest standard parameter set. The low
//! hexadecimal digit of each post-quantum code is its NIST security category,
//! so every one of those codes ends in 5.
//!
//! Post-quantum schemes come from pure-Rust implementations: the RustCrypto
//! crates for FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA),
//! the RustCrypto hqc-kem release candidate (HQC specification of 22 August
//! 2025), frodo-kem-rs for FrodoKEM, sqisign-rs for round-3 SQIsign,
//! quadric-uov for round-3 UOV and faest for FAEST v2, and X448 comes from
//! the RustCrypto x448 crate. Each post-quantum crate checks the official
//! known-answer tests in its own repository. None of them is known to have
//! had an independent audit, as the README and the security review say.
//!
//! Every shared secret leaves this module in a buffer that is wiped when
//! dropped, and so is every stream that signing randomness is drawn from.

use crate::error::{Error, Result};
use caltrop_params::{self as params, Family, KemParams, SigParams};
use faest::{signature::SignatureEncoding as _, ByteEncoding as _, KeypairGenerator as _};
use ml_dsa::{KeyExport as _, KeyInit as _};
use ml_kem::{Decapsulate as _, Encapsulate as _, Kem as _, TryKeyInit as _};
use rand::CryptoRng;
use shake::digest::{ExtendableOutput, Update, XofReader};
use signature::{Keypair as _, Signer as _, Verifier as _};
use std::fmt;
use zeroize::Zeroizing;

/// A secret byte string that is wiped when dropped.
pub type SecretBytes = Zeroizing<Vec<u8>>;

/// Key encapsulation mechanisms Caltrop can use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum KemAlg {
    X448,
    MlKem1024,
    /// HQC-5, called HQC-256 by the implementation.
    Hqc5,
    /// eFrodoKEM-1344-SHAKE, ephemeral use only.
    EFrodo1344Shake,
}

impl KemAlg {
    pub const ALL: [KemAlg; 4] = [
        KemAlg::X448,
        KemAlg::MlKem1024,
        KemAlg::Hqc5,
        KemAlg::EFrodo1344Shake,
    ];

    /// Wire code (private-use range defined by the Caltrop draft).
    pub const fn code(self) -> u16 {
        match self {
            KemAlg::X448 => 0x0002,
            KemAlg::MlKem1024 => 0x0015,
            KemAlg::Hqc5 => 0x0025,
            KemAlg::EFrodo1344Shake => 0x0035,
        }
    }

    pub fn from_code(code: u16) -> Option<KemAlg> {
        KemAlg::ALL.iter().copied().find(|a| a.code() == code)
    }

    pub fn params(self) -> &'static KemParams {
        match self {
            KemAlg::X448 => &params::X448,
            KemAlg::MlKem1024 => &params::ML_KEM_1024,
            KemAlg::Hqc5 => &params::HQC_5,
            KemAlg::EFrodo1344Shake => &params::EFRODO_1344_SHAKE,
        }
    }

    pub fn family(self) -> Family {
        self.params().family
    }

    pub fn name(self) -> &'static str {
        self.params().name
    }

    /// True when a key pair must be thrown away after one encapsulation.
    pub fn ephemeral_only(self) -> bool {
        self.params().ephemeral_only
    }

    fn frodo(self) -> Option<frodo_kem_rs::Algorithm> {
        match self {
            KemAlg::EFrodo1344Shake => Some(frodo_kem_rs::Algorithm::EphemeralFrodoKem1344Shake),
            _ => None,
        }
    }
}

/// Signature schemes Caltrop can use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SigAlg {
    MlDsa87,
    SlhDsaSha2_256s,
    /// SQIsign at NIST level V, round 3.
    SqisignV,
    /// UOV-V with a compressed public key, round 3.
    UovVPkc,
    /// FAEST-256s, specification v2.
    Faest256s,
}

impl SigAlg {
    pub const ALL: [SigAlg; 5] = [
        SigAlg::MlDsa87,
        SigAlg::SlhDsaSha2_256s,
        SigAlg::SqisignV,
        SigAlg::UovVPkc,
        SigAlg::Faest256s,
    ];

    pub const fn code(self) -> u16 {
        match self {
            SigAlg::MlDsa87 => 0x0105,
            SigAlg::SlhDsaSha2_256s => 0x0115,
            SigAlg::SqisignV => 0x0125,
            SigAlg::UovVPkc => 0x0135,
            SigAlg::Faest256s => 0x0145,
        }
    }

    pub fn from_code(code: u16) -> Option<SigAlg> {
        SigAlg::ALL.iter().copied().find(|a| a.code() == code)
    }

    pub fn params(self) -> &'static SigParams {
        match self {
            SigAlg::MlDsa87 => &params::ML_DSA_87,
            SigAlg::SlhDsaSha2_256s => &params::SLH_DSA_SHA2_256S,
            SigAlg::SqisignV => &params::SQISIGN_V,
            SigAlg::UovVPkc => &params::UOV_V_PKC,
            SigAlg::Faest256s => &params::FAEST_256S,
        }
    }

    pub fn family(self) -> Family {
        self.params().family
    }

    pub fn name(self) -> &'static str {
        self.params().name
    }
}

/// A KEM decapsulation key. Every variant wipes itself when dropped.
pub enum KemSecret {
    X448(Box<x448::StaticSecret>),
    MlKem1024(Box<ml_kem::DecapsulationKey1024>),
    Hqc5(Box<hqc_kem::DecapsulationKey<hqc_kem::Hqc256Params>>),
    Frodo(KemAlg, Box<frodo_kem_rs::DecryptionKey>),
}

impl KemSecret {
    pub fn alg(&self) -> KemAlg {
        match self {
            KemSecret::X448(_) => KemAlg::X448,
            KemSecret::MlKem1024(_) => KemAlg::MlKem1024,
            KemSecret::Hqc5(_) => KemAlg::Hqc5,
            KemSecret::Frodo(alg, _) => *alg,
        }
    }
}

impl KemSecret {
    /// A second handle on the same decapsulation key, for the break drills,
    /// which play an attacker who has recovered it.
    pub fn duplicate(&self) -> KemSecret {
        match self {
            KemSecret::X448(k) => KemSecret::X448(k.clone()),
            KemSecret::MlKem1024(k) => KemSecret::MlKem1024(k.clone()),
            KemSecret::Hqc5(k) => KemSecret::Hqc5(k.clone()),
            KemSecret::Frodo(alg, k) => KemSecret::Frodo(*alg, k.clone()),
        }
    }
}

impl KemKeyPair {
    pub fn duplicate(&self) -> KemKeyPair {
        KemKeyPair {
            alg: self.alg,
            public: self.public.clone(),
            secret: self.secret.duplicate(),
        }
    }
}

impl SigKeyPair {
    pub fn duplicate(&self) -> Result<SigKeyPair> {
        Ok(SigKeyPair {
            alg: self.alg,
            public: self.public.clone(),
            secret: self.secret.duplicate()?,
        })
    }
}

impl fmt::Debug for KemSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KemSecret({}, redacted)", self.alg().name())
    }
}

/// A KEM key pair with the public key already encoded.
#[derive(Debug)]
pub struct KemKeyPair {
    pub alg: KemAlg,
    pub public: Vec<u8>,
    pub secret: KemSecret,
}

/// Parses an X448 share, refusing the low-order points whose products are
/// predictable (RFC 7748, Section 6.2).
fn x448_point(bytes: &[u8]) -> Result<x448::PublicKey> {
    x448::PublicKey::from_bytes(bytes).ok_or(Error::LowOrderPoint)
}

/// Copies an X448 output into a wiped buffer, refusing the all-zero value a
/// low-order point would give, as a second line behind [`x448_point`].
fn x448_finish(ss: x448::SharedSecret) -> Result<SecretBytes> {
    use subtle::ConstantTimeEq as _;
    let bytes = ss.as_bytes();
    if bool::from(bytes.ct_eq(&[0u8; 56])) {
        return Err(Error::LowOrderPoint);
    }
    Ok(Zeroizing::new(bytes.to_vec()))
}

pub fn kem_keygen<R: CryptoRng>(alg: KemAlg, rng: &mut R) -> KemKeyPair {
    match alg {
        KemAlg::X448 => {
            let sk = x448::StaticSecret::random_from_rng(rng);
            let pk = x448::PublicKey::from(&sk);
            KemKeyPair {
                alg,
                public: pk.as_bytes().to_vec(),
                secret: KemSecret::X448(Box::new(sk)),
            }
        }
        KemAlg::MlKem1024 => {
            let (dk, ek) = ml_kem::MlKem1024::generate_keypair_from_rng(rng);
            KemKeyPair {
                alg,
                public: ek.to_bytes().to_vec(),
                secret: KemSecret::MlKem1024(Box::new(dk)),
            }
        }
        KemAlg::Hqc5 => {
            let (ek, dk) = hqc_kem::Hqc256::generate_key(rng);
            KemKeyPair {
                alg,
                public: ek.as_ref().to_vec(),
                secret: KemSecret::Hqc5(Box::new(dk)),
            }
        }
        KemAlg::EFrodo1344Shake => {
            let fa = alg.frodo().expect("FrodoKEM variant");
            let (ek, dk) = fa.generate_keypair(&mut *rng);
            KemKeyPair {
                alg,
                public: ek.value().to_vec(),
                secret: KemSecret::Frodo(alg, Box::new(dk)),
            }
        }
    }
}

/// Encapsulates to `public`, returning `(ciphertext, shared_secret)`.
pub fn kem_encapsulate<R: CryptoRng>(
    alg: KemAlg,
    public: &[u8],
    rng: &mut R,
) -> Result<(Vec<u8>, SecretBytes)> {
    if public.len() != alg.params().public_key {
        return Err(Error::InvalidKey(alg.name()));
    }
    match alg {
        KemAlg::X448 => {
            let peer = x448_point(public)?;
            let eph = x448::StaticSecret::random_from_rng(rng);
            let ct = x448::PublicKey::from(&eph).as_bytes().to_vec();
            x448_finish(eph.diffie_hellman(&peer)).map(|ss| (ct, ss))
        }
        KemAlg::MlKem1024 => {
            let ek = ml_kem::EncapsulationKey1024::new_from_slice(public)
                .map_err(|_| Error::InvalidKey(alg.name()))?;
            let (ct, ss) = ek.encapsulate_with_rng(rng);
            Ok((ct.to_vec(), Zeroizing::new(ss.to_vec())))
        }
        KemAlg::Hqc5 => {
            let ek = hqc_kem::EncapsulationKey::<hqc_kem::Hqc256Params>::try_from(public)
                .map_err(|_| Error::InvalidKey(alg.name()))?;
            let (ct, ss) = ek.encapsulate(rng);
            Ok((ct.as_ref().to_vec(), Zeroizing::new(ss.as_ref().to_vec())))
        }
        KemAlg::EFrodo1344Shake => {
            let fa = alg.frodo().expect("FrodoKEM variant");
            let ek = fa
                .encryption_key_from_bytes(public)
                .map_err(|_| Error::InvalidKey(alg.name()))?;
            let (ct, ss) = ek
                .encapsulate_with_rng(&mut *rng)
                .map_err(|_| Error::InvalidKey(alg.name()))?;
            Ok((ct.value().to_vec(), Zeroizing::new(ss.value().to_vec())))
        }
    }
}

/// Decapsulates `ct` with `secret`. ML-KEM, HQC and FrodoKEM use implicit
/// rejection, so a corrupted ciphertext yields an unrelated secret, not an
/// error; the Finished MAC is what catches it.
pub fn kem_decapsulate(secret: &KemSecret, ct: &[u8]) -> Result<SecretBytes> {
    let alg = secret.alg();
    if ct.len() != alg.params().ciphertext {
        return Err(Error::InvalidCiphertext(alg.name()));
    }
    match secret {
        KemSecret::X448(sk) => x448_finish(sk.diffie_hellman(&x448_point(ct)?)),
        KemSecret::MlKem1024(dk) => {
            let c = ml_kem::Ciphertext::<ml_kem::MlKem1024>::try_from(ct)
                .map_err(|_| Error::InvalidCiphertext(alg.name()))?;
            Ok(Zeroizing::new(dk.decapsulate(&c).to_vec()))
        }
        KemSecret::Hqc5(dk) => {
            let c = hqc_kem::Ciphertext::<hqc_kem::Hqc256Params>::try_from(ct)
                .map_err(|_| Error::InvalidCiphertext(alg.name()))?;
            Ok(Zeroizing::new(dk.decapsulate(&c).as_ref().to_vec()))
        }
        KemSecret::Frodo(alg, dk) => {
            let fa = alg.frodo().expect("FrodoKEM variant");
            let c = fa
                .ciphertext_from_bytes(ct)
                .map_err(|_| Error::InvalidCiphertext(alg.name()))?;
            let ss = dk
                .decapsulate_shared_secret(&c)
                .map_err(|_| Error::InvalidCiphertext(alg.name()))?;
            Ok(Zeroizing::new(ss.value().to_vec()))
        }
    }
}

/// A signing key. Every variant wipes itself when dropped.
pub enum SigSecret {
    MlDsa87(Box<ml_dsa::SigningKey<ml_dsa::MlDsa87>>),
    SlhDsaSha2_256s(Box<slh_dsa::SigningKey<slh_dsa::Sha2_256s>>),
    /// SQIsign signs with fresh randomness; Caltrop derives it from a secret
    /// nonce key and the message, as deterministic ECDSA does, so a weak
    /// system generator at signing time cannot leak the key.
    SqisignV {
        key: Box<sqisign_rs::SigningKey<sqisign_rs::Level5>>,
        nonce_key: Zeroizing<[u8; 32]>,
    },
    UovVPkc(Box<quadric_uov::SecretKey>),
    Faest256s(Box<faest::FAEST256sSigningKey>),
}

impl SigSecret {
    pub fn alg(&self) -> SigAlg {
        match self {
            SigSecret::MlDsa87(_) => SigAlg::MlDsa87,
            SigSecret::SlhDsaSha2_256s(_) => SigAlg::SlhDsaSha2_256s,
            SigSecret::SqisignV { .. } => SigAlg::SqisignV,
            SigSecret::UovVPkc(_) => SigAlg::UovVPkc,
            SigSecret::Faest256s(_) => SigAlg::Faest256s,
        }
    }
}

impl SigSecret {
    /// A second handle on the same key, by way of each scheme's own key
    /// encoding. Only the attack harness needs this: it plays a party that
    /// has recovered a key, which is what a perfect break gives an attacker.
    pub fn duplicate(&self) -> Result<SigSecret> {
        Ok(match self {
            SigSecret::MlDsa87(k) => SigSecret::MlDsa87(k.clone()),
            SigSecret::SlhDsaSha2_256s(k) => SigSecret::SlhDsaSha2_256s(k.clone()),
            SigSecret::SqisignV { key, nonce_key } => SigSecret::SqisignV {
                key: Box::new(
                    sqisign_rs::SigningKey::<sqisign_rs::Level5>::from_bytes(&key.to_bytes())
                        .map_err(|_| Error::InvalidKey(SigAlg::SqisignV.name()))?,
                ),
                nonce_key: nonce_key.clone(),
            },
            SigSecret::UovVPkc(k) => SigSecret::UovVPkc(Box::new(
                quadric_uov::SecretKey::from_bytes(UOV_PARAMS, &k.to_bytes())
                    .map_err(|_| Error::InvalidKey(SigAlg::UovVPkc.name()))?,
            )),
            SigSecret::Faest256s(k) => SigSecret::Faest256s(Box::new(
                faest::FAEST256sSigningKey::try_from(k.to_bytes().as_ref())
                    .map_err(|_| Error::InvalidKey(SigAlg::Faest256s.name()))?,
            )),
        })
    }
}

impl fmt::Debug for SigSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigSecret({}, redacted)", self.alg().name())
    }
}

/// A signature key pair with the public key already encoded.
#[derive(Debug)]
pub struct SigKeyPair {
    pub alg: SigAlg,
    pub public: Vec<u8>,
    pub secret: SigSecret,
}

/// SHAKE256 output used as a random stream, for the schemes that ask for a
/// generator at signing time. It implements the `rand_core` 0.6 traits that
/// sqisign-rs expects.
struct XofStream(shake::Shake256Reader);

impl XofStream {
    fn new(domain: &[u8], key: &[u8], msg: &[u8]) -> XofStream {
        let mut h = shake::Shake256::default();
        h.update(&(domain.len() as u16).to_be_bytes());
        h.update(domain);
        h.update(&(key.len() as u16).to_be_bytes());
        h.update(key);
        h.update(msg);
        XofStream(h.finalize_xof())
    }
}

impl rand_core06::RngCore for XofStream {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.0.read(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.0.read(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.read(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), rand_core06::Error> {
        self.0.read(dest);
        Ok(())
    }
}

impl rand_core06::CryptoRng for XofStream {}

const UOV_PARAMS: &quadric_uov::Params = &quadric_uov::Params::V;

pub fn sig_keygen<R: CryptoRng>(alg: SigAlg, rng: &mut R) -> SigKeyPair {
    match alg {
        SigAlg::MlDsa87 => {
            let sk =
                <ml_dsa::SigningKey<ml_dsa::MlDsa87> as ml_dsa::Generate>::generate_from_rng(rng);
            let public = sk.verifying_key().to_bytes().to_vec();
            SigKeyPair {
                alg,
                public,
                secret: SigSecret::MlDsa87(Box::new(sk)),
            }
        }
        SigAlg::SlhDsaSha2_256s => {
            let sk = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::new(rng);
            let public = sk.verifying_key().to_vec();
            SigKeyPair {
                alg,
                public,
                secret: SigSecret::SlhDsaSha2_256s(Box::new(sk)),
            }
        }
        SigAlg::SqisignV => {
            // Key generation draws its randomness from a stream seeded by the
            // caller's generator, so seeded test generators stay reproducible.
            let mut seed = Zeroizing::new([0u8; 32]);
            rng.fill_bytes(seed.as_mut());
            let mut nonce_key = Zeroizing::new([0u8; 32]);
            rng.fill_bytes(nonce_key.as_mut());
            let mut stream = XofStream::new(b"caltrop sqisign keygen", seed.as_ref(), &[]);
            let (pk, sk) = sqisign_rs::generate::<sqisign_rs::Level5>(&mut stream);
            SigKeyPair {
                alg,
                public: pk.to_bytes().to_vec(),
                secret: SigSecret::SqisignV {
                    key: Box::new(sk),
                    nonce_key,
                },
            }
        }
        SigAlg::UovVPkc => {
            let pair = quadric_uov::keygen(UOV_PARAMS, rng);
            SigKeyPair {
                alg,
                public: pair.public.to_bytes(),
                secret: SigSecret::UovVPkc(Box::new(pair.secret)),
            }
        }
        SigAlg::Faest256s => {
            let sk = faest::FAEST256sSigningKey::generate(rng);
            let public = sk.verifying_key().to_vec();
            SigKeyPair {
                alg,
                public,
                secret: SigSecret::Faest256s(Box::new(sk)),
            }
        }
    }
}

/// Signs `msg`. ML-DSA, SLH-DSA and FAEST use their deterministic variants;
/// SQIsign and UOV draw their randomness from SHAKE256 over a secret key and
/// the message. Fails only on the negligible internal events SQIsign's
/// reference implementation also reports.
pub fn sign(secret: &SigSecret, msg: &[u8]) -> Result<Vec<u8>> {
    Ok(match secret {
        SigSecret::MlDsa87(sk) => {
            let s: ml_dsa::Signature<ml_dsa::MlDsa87> = sk.sign(msg);
            s.encode().to_vec()
        }
        SigSecret::SlhDsaSha2_256s(sk) => {
            let s: slh_dsa::Signature<slh_dsa::Sha2_256s> = sk.sign(msg);
            s.to_vec()
        }
        SigSecret::SqisignV { key, nonce_key } => {
            // The reference reports a failure on negligible internal events;
            // a fresh domain-separated stream per attempt makes a retry
            // meaningful without giving up determinism.
            let mut out = None;
            for attempt in 0u8..8 {
                let domain = [b"caltrop sqisign nonce ".as_slice(), &[attempt]].concat();
                let mut stream = XofStream::new(&domain, nonce_key.as_ref(), msg);
                if let Ok(s) = key.sign(msg, &mut stream) {
                    out = Some(s.to_bytes().to_vec());
                    break;
                }
            }
            out.ok_or(Error::SigningFailed(SigAlg::SqisignV.name()))?
        }
        SigSecret::UovVPkc(sk) => {
            let mut salt = [0u8; quadric_uov::SALT_BYTES];
            XofStream::new(b"caltrop uov salt", sk.seed(), msg)
                .0
                .read(&mut salt);
            sk.sign_with_salt(msg, &salt)
                .map_err(|_| Error::SigningFailed(SigAlg::UovVPkc.name()))?
                .to_bytes()
        }
        SigSecret::Faest256s(sk) => {
            let s: Box<faest::FAEST256sSignature> = sk.sign(msg);
            s.to_bytes().to_vec()
        }
    })
}

/// Verifies `sig` over `msg` under `public`. `what` names the object being
/// checked so the error says which signature failed.
pub fn verify(
    alg: SigAlg,
    public: &[u8],
    msg: &[u8],
    sig: &[u8],
    what: &'static str,
) -> Result<()> {
    let p = alg.params();
    if public.len() != p.public_key {
        return Err(Error::InvalidKey(alg.name()));
    }
    if sig.len() != p.signature {
        return Err(Error::BadSignature(what));
    }
    match alg {
        SigAlg::MlDsa87 => {
            let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::new_from_slice(public)
                .map_err(|_| Error::InvalidKey(alg.name()))?;
            let enc = ml_dsa::EncodedSignature::<ml_dsa::MlDsa87>::try_from(sig)
                .map_err(|_| Error::BadSignature(what))?;
            let s = ml_dsa::Signature::<ml_dsa::MlDsa87>::decode(&enc)
                .ok_or(Error::BadSignature(what))?;
            vk.verify(msg, &s).map_err(|_| Error::BadSignature(what))
        }
        SigAlg::SlhDsaSha2_256s => {
            let vk = slh_dsa::VerifyingKey::<slh_dsa::Sha2_256s>::try_from(public)
                .map_err(|_| Error::InvalidKey(alg.name()))?;
            let s = slh_dsa::Signature::<slh_dsa::Sha2_256s>::try_from(sig)
                .map_err(|_| Error::BadSignature(what))?;
            vk.verify(msg, &s).map_err(|_| Error::BadSignature(what))
        }
        SigAlg::SqisignV => {
            let vk = sqisign_rs::PublicKey::<sqisign_rs::Level5>::from_bytes(public)
                .map_err(|_| Error::InvalidKey(alg.name()))?;
            let s = sqisign_rs::Signature::<sqisign_rs::Level5>::from_bytes(sig)
                .map_err(|_| Error::BadSignature(what))?;
            vk.verify(msg, &s).map_err(|_| Error::BadSignature(what))
        }
        SigAlg::UovVPkc => {
            let vk = quadric_uov::CompressedPublicKey::from_bytes(UOV_PARAMS, public)
                .map_err(|_| Error::InvalidKey(alg.name()))?;
            let s = quadric_uov::Signature::from_bytes(UOV_PARAMS, sig)
                .map_err(|_| Error::BadSignature(what))?;
            if vk.verify(msg, &s) {
                Ok(())
            } else {
                Err(Error::BadSignature(what))
            }
        }
        SigAlg::Faest256s => {
            let vk = faest::FAEST256sVerificationKey::try_from(public)
                .map_err(|_| Error::InvalidKey(alg.name()))?;
            let s =
                faest::FAEST256sSignature::try_from(sig).map_err(|_| Error::BadSignature(what))?;
            vk.verify(msg, &s).map_err(|_| Error::BadSignature(what))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    #[test]
    fn every_kem_round_trips_with_published_sizes() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        for alg in KemAlg::ALL {
            let kp = kem_keygen(alg, &mut rng);
            assert_eq!(
                kp.public.len(),
                alg.params().public_key,
                "{alg:?} public key"
            );
            let (ct, ss) = kem_encapsulate(alg, &kp.public, &mut rng).unwrap();
            assert_eq!(ct.len(), alg.params().ciphertext, "{alg:?} ciphertext");
            assert_eq!(
                ss.len(),
                alg.params().shared_secret,
                "{alg:?} shared secret"
            );
            let ss2 = kem_decapsulate(&kp.secret, &ct).unwrap();
            assert_eq!(*ss, *ss2, "{alg:?} decapsulation");
        }
    }

    #[test]
    fn every_signature_scheme_signs_with_published_sizes() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(9);
        for alg in SigAlg::ALL {
            let kp = sig_keygen(alg, &mut rng);
            assert_eq!(
                kp.public.len(),
                alg.params().public_key,
                "{alg:?} public key"
            );
            let sig = sign(&kp.secret, b"caltrop").unwrap();
            assert_eq!(sig.len(), alg.params().signature, "{alg:?} signature");
            verify(alg, &kp.public, b"caltrop", &sig, "test").unwrap();
            assert!(verify(alg, &kp.public, b"caltroq", &sig, "test").is_err());
            let mut flipped = sig.clone();
            flipped[sig.len() / 2] ^= 0x10;
            assert!(
                verify(alg, &kp.public, b"caltrop", &flipped, "test").is_err(),
                "{alg:?} accepted a flipped signature"
            );
        }
    }

    #[test]
    fn derandomised_signers_are_deterministic_per_message() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(11);
        for alg in [SigAlg::SqisignV, SigAlg::UovVPkc] {
            let kp = sig_keygen(alg, &mut rng);
            let a = sign(&kp.secret, b"one").unwrap();
            let b = sign(&kp.secret, b"one").unwrap();
            let c = sign(&kp.secret, b"two").unwrap();
            assert_eq!(a, b, "{alg:?}");
            assert_ne!(a, c, "{alg:?}");
        }
    }

    #[test]
    fn registry_and_implementation_agree_on_every_size() {
        for k in KemAlg::ALL {
            assert!(params::ALL_KEMS.contains(k.params()));
        }
        for s in SigAlg::ALL {
            assert!(params::ALL_SIGS.contains(s.params()));
        }
        assert_eq!(
            quadric_uov::Params::V.compressed_pk_bytes(),
            params::UOV_V_PKC.public_key
        );
        assert_eq!(
            quadric_uov::Params::V.signature_bytes(),
            params::UOV_V_PKC.signature
        );
    }

    #[test]
    fn codes_round_trip() {
        for a in KemAlg::ALL {
            assert_eq!(KemAlg::from_code(a.code()), Some(a));
        }
        for a in SigAlg::ALL {
            assert_eq!(SigAlg::from_code(a.code()), Some(a));
        }
    }
}
