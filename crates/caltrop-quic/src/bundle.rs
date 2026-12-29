//! The trust bundle a field-test server hands to its clients.
//!
//! A bundle carries exactly what a client must trust in advance: the chain
//! root, the landmark authority's five public keys and one signed landmark
//! head, and, when the server also runs the TLS 1.3 calibration baseline,
//! that baseline's root certificate, so one fingerprint covers both. It holds
//! no secret, so it can travel by any channel, but whoever controls the
//! bundle controls who the client believes, so its fingerprint should be
//! compared over a second channel (read it out, or check it on the server's
//! console) before the first run. Reading a bundle checks its fingerprint and
//! then every landmark signature.

use caltrop_core::alg::SigAlg;
use caltrop_core::hash::sha3_512;
use caltrop_core::ledger::{escape, from_hex, to_hex, unescape};
use caltrop_core::messages::check_server_name;
use caltrop_core::mtc::LandmarkHead;
use caltrop_core::pki::TrustStore;
use caltrop_core::{Error, Result};

const MAGIC: &str = "caltrop-trust-bundle v1";

/// A parsed and verified bundle.
#[derive(Clone, Debug)]
pub struct Bundle {
    pub server_name: String,
    pub trust: TrustStore,
    /// DER of the TLS baseline's root certificate, if the server runs one.
    pub baseline_root: Option<Vec<u8>>,
    pub fingerprint: String,
}

fn alg_from_hex(s: &str) -> Result<SigAlg> {
    let code = u16::from_str_radix(s, 16).map_err(|_| Error::Decode("bundle algorithm"))?;
    SigAlg::from_code(code).ok_or(Error::UnknownAlgorithm(code))
}

/// Writes a bundle. The last line is a SHA3-512 fingerprint of the others.
pub fn write(
    server_name: &str,
    root: (&str, SigAlg, &[u8]),
    authority_keys: &[(SigAlg, Vec<u8>)],
    head: &LandmarkHead,
    baseline_root: Option<&[u8]>,
) -> String {
    let mut body = String::new();
    body.push_str(MAGIC);
    body.push('\n');
    body.push_str(&format!("name\t{}\n", escape(server_name)));
    body.push_str(&format!(
        "root\t{}\t{:04x}\t{}\n",
        escape(root.0),
        root.1.code(),
        to_hex(root.2)
    ));
    for (alg, pk) in authority_keys {
        body.push_str(&format!("authority\t{:04x}\t{}\n", alg.code(), to_hex(pk)));
    }
    body.push_str(&format!(
        "landmark\t{}\t{}\t{}\t{}\n",
        escape(&head.authority),
        head.id,
        head.tree_size,
        to_hex(&head.root)
    ));
    for (alg, sig) in &head.signatures {
        body.push_str(&format!(
            "landmark-signature\t{:04x}\t{}\n",
            alg.code(),
            to_hex(sig)
        ));
    }
    if let Some(der) = baseline_root {
        body.push_str(&format!("baseline\t{}\n", to_hex(der)));
    }
    let fp = to_hex(&sha3_512(&[body.as_bytes()]));
    body.push_str(&format!("fingerprint\t{fp}\n"));
    body
}

/// Short form of a fingerprint for reading aloud: eight groups of four.
pub fn short_fingerprint(fp: &str) -> String {
    fp.as_bytes()
        .chunks(4)
        .take(8)
        .map(|c| std::str::from_utf8(c).unwrap_or("????"))
        .collect::<Vec<_>>()
        .join("-")
}

/// Parses a bundle, checks its fingerprint and every landmark signature.
pub fn read(text: &str) -> Result<Bundle> {
    let Some(fp_at) = text.rfind("fingerprint\t") else {
        return Err(Error::Decode("a bundle without a fingerprint"));
    };
    let (body, fp_line) = text.split_at(fp_at);
    let fingerprint = fp_line
        .trim_end()
        .strip_prefix("fingerprint\t")
        .ok_or(Error::Decode("bundle fingerprint"))?
        .to_string();
    if to_hex(&sha3_512(&[body.as_bytes()])) != fingerprint {
        return Err(Error::Integrity(
            "the bundle does not match its fingerprint",
        ));
    }
    let mut lines = body.lines();
    if lines.next() != Some(MAGIC) {
        return Err(Error::Decode("bundle header"));
    }
    let mut name = None;
    let mut root = None;
    let mut authorities = Vec::new();
    let mut head: Option<LandmarkHead> = None;
    let mut baseline_root = None;
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        match (f.first().copied(), f.len()) {
            (Some("name"), 2) => {
                let n = unescape(f[1])?;
                check_server_name(&n)?;
                name = Some(n);
            }
            (Some("root"), 4) => {
                root = Some((unescape(f[1])?, alg_from_hex(f[2])?, from_hex(f[3])?))
            }
            (Some("authority"), 3) => authorities.push((alg_from_hex(f[1])?, from_hex(f[2])?)),
            (Some("landmark"), 5) => {
                let root_bytes = from_hex(f[4])?;
                let mut r = [0u8; caltrop_core::hash::HASH_LEN];
                if root_bytes.len() != caltrop_core::hash::HASH_LEN {
                    return Err(Error::Decode("landmark root"));
                }
                r.copy_from_slice(&root_bytes);
                head = Some(LandmarkHead {
                    authority: unescape(f[1])?,
                    id: f[2].parse().map_err(|_| Error::Decode("landmark id"))?,
                    tree_size: f[3].parse().map_err(|_| Error::Decode("landmark size"))?,
                    root: r,
                    signatures: Vec::new(),
                });
            }
            (Some("baseline"), 2) if baseline_root.is_none() => {
                let der = from_hex(f[1])?;
                if der.is_empty() || der.len() > 16 * 1024 {
                    return Err(Error::Decode("baseline root"));
                }
                baseline_root = Some(der);
            }
            (Some("landmark-signature"), 3) => {
                let h = head
                    .as_mut()
                    .ok_or(Error::Decode("a landmark signature before its landmark"))?;
                h.signatures.push((alg_from_hex(f[1])?, from_hex(f[2])?));
            }
            _ => return Err(Error::Decode("bundle line")),
        }
    }
    let server_name = name.ok_or(Error::Decode("bundle name"))?;
    let (root_name, root_alg, root_key) = root.ok_or(Error::Decode("bundle root"))?;
    let head = head.ok_or(Error::Decode("bundle landmark"))?;
    let mut trust = TrustStore::new();
    trust.add_root(&root_name, root_alg, root_key);
    trust.install_landmark(head, &authorities)?;
    Ok(Bundle {
        server_name,
        trust,
        baseline_root,
        fingerprint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use caltrop_core::testing::TestPki;
    use rand::SeedableRng;

    fn sample() -> String {
        let mut rng = rand::rngs::StdRng::seed_from_u64(5);
        let p = TestPki::generate("caltrop.test", 8, &mut rng);
        write(
            &p.server_name,
            (&p.root.name, p.root.key.alg, &p.root.key.public),
            &p.mtc_authority.public_keys(),
            &p.landmark,
            Some(&[0x30, 0x03, 0x02, 0x01, 0x05]),
        )
    }

    #[test]
    fn a_bundle_round_trips_and_installs_every_family() {
        let text = sample();
        let b = read(&text).unwrap();
        assert_eq!(b.server_name, "caltrop.test");
        let lm = b.trust.landmark(1).unwrap();
        assert_eq!(lm.families.len(), 5);
        assert_eq!(short_fingerprint(&b.fingerprint).len(), 39);
        assert_eq!(
            b.baseline_root.as_deref(),
            Some(&[0x30, 0x03, 0x02, 0x01, 0x05][..])
        );
        // A bundle from a server without the baseline still reads.
        let start = text.find("baseline\t").unwrap();
        let body = text[..start].to_string();
        let fp = to_hex(&sha3_512(&[body.as_bytes()]));
        let plain = read(&format!("{body}fingerprint\t{fp}\n")).unwrap();
        assert!(plain.baseline_root.is_none());
    }

    #[test]
    fn edits_to_a_bundle_are_refused() {
        let text = sample();
        let edited = text.replacen("caltrop.test", "evil.test", 1);
        assert_eq!(
            read(&edited).unwrap_err(),
            Error::Integrity("the bundle does not match its fingerprint")
        );
        // Recomputing the fingerprint does not help: the landmark signatures
        // still have to verify under the listed authority keys.
        let body_end = text.rfind("fingerprint\t").unwrap();
        let mut body = text[..body_end].to_string();
        let i = body.find("landmark-signature\t").unwrap() + 30;
        let c = body.as_bytes()[i];
        body.replace_range(i..i + 1, if c == b'0' { "1" } else { "0" });
        let fp = to_hex(&sha3_512(&[body.as_bytes()]));
        let reforged = format!("{body}fingerprint\t{fp}\n");
        assert!(matches!(read(&reforged), Err(Error::BadSignature(_))));
    }
}
