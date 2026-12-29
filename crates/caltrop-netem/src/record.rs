//! Writing results the way every Caltrop tool does: new files only, stamped
//! in UTC, with a ledger sealed by a fresh ML-DSA-87 key and read back
//! before it is written.

use caltrop_core::alg::{self, SigAlg};
use caltrop_core::hash::sha3_512;
use caltrop_core::ledger::{to_hex, verify_text, Ledger};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// A file stamp such as `20261214-101500Z` and a human stamp such as
/// `2026-12-14 10:15:00 UTC`.
pub fn stamps(unix_ms: u64) -> (String, String) {
    let secs = (unix_ms / 1000) as i64;
    let (y, mo, d) = civil_from_days(secs.div_euclid(86_400));
    let rem = secs.rem_euclid(86_400);
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    (
        format!("{y:04}{mo:02}{d:02}-{h:02}{mi:02}{s:02}Z"),
        format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02} UTC"),
    )
}

/// The folder `data/<name>` below the working directory, where the tools
/// put their results unless told otherwise.
pub fn data_dir(name: &str) -> PathBuf {
    Path::new("data").join(name)
}

/// Writes a file that must not exist yet, so no run ever replaces another.
pub fn write_new(path: &Path, body: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    f.write_all(body)?;
    f.sync_all()
}

/// SHA3-512 of some bytes in hex, for ledger entries that fix a file.
pub fn digest(bytes: &[u8]) -> String {
    to_hex(&sha3_512(&[bytes]))
}

/// Seals a ledger with a fresh ML-DSA-87 key and checks the text verifies
/// before handing it back with the key's short identifier.
pub fn seal(ledger: &Ledger) -> Result<(String, String), String> {
    let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
    let key = alg::sig_keygen(SigAlg::MlDsa87, &mut rng);
    let seal = ledger
        .seal(&key)
        .map_err(|e| format!("could not seal the ledger: {e}"))?;
    let text = ledger.to_text(Some(&seal));
    verify_text(&text, Some((key.alg, &key.public)))
        .map_err(|e| format!("ledger self-check failed: {e}"))?;
    let id = to_hex(&sha3_512(&[&key.public]))[..16].to_string();
    Ok((text, id))
}

/// A number with its noun, for people: `1 round`, `3 rounds`.
pub fn count(n: usize, noun: &str) -> String {
    format!("{n} {noun}{}", if n == 1 { "" } else { "s" })
}

/// A lowercase slug of free text for file names.
pub fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let t = out.trim_end_matches('-');
    if t.is_empty() {
        "run".into()
    } else {
        t.chars().take(40).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps_are_utc_slugs_are_safe_and_counts_agree() {
        assert_eq!(
            stamps(1_797_112_981_000),
            (
                "20261212-220301Z".to_string(),
                "2026-12-12 22:03:01 UTC".to_string()
            )
        );
        assert_eq!(slug("Al-Khobar measured"), "al-khobar-measured");
        assert_eq!(slug("../../x"), "x");
        assert_eq!(slug("!!!"), "run");
        assert_eq!(count(1, "round"), "1 round");
        assert_eq!(count(0, "round"), "0 rounds");
    }

    #[test]
    fn a_sealed_ledger_verifies() {
        let mut l = Ledger::new();
        l.append(1, "run.start", "a=b").unwrap();
        let (text, id) = seal(&l).unwrap();
        assert!(text.starts_with("0\t1\trun.start\t") && text.contains("\nseal\t"));
        assert_eq!(id.len(), 16);
        assert!(verify_text(&text, None).is_ok());
    }
}
