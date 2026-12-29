//! Verifies a sealed Caltrop ledger: recomputes every hash in the chain,
//! checks the seal, and optionally insists on a known seal key.
//!
//! caltrop-ledger FILE [--key HEX]

use caltrop_core::alg::SigAlg;
use caltrop_core::hash::sha3_512;
use caltrop_core::ledger::{from_hex, to_hex, verify_text};
use std::collections::BTreeMap;

const HELP: &str = "Usage: caltrop-ledger FILE [--key HEX]

With --key, the seal must be by that ML-DSA-87 public key.";

fn usage(problem: &str) -> ! {
    eprintln!("{problem}\n\n{HELP}");
    std::process::exit(2);
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut path: Option<String> = None;
    let mut key: Option<Vec<u8>> = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--help" | "-h" => {
                println!("{HELP}");
                return;
            }
            "--key" => match args.next().as_deref().map(from_hex) {
                Some(Ok(k)) => key = Some(k),
                Some(Err(_)) => usage("--key takes a public key in lowercase hex"),
                None => usage("--key needs a value"),
            },
            _ if a.starts_with('-') => usage(&format!("Unknown option {a}")),
            _ if path.is_none() => path = Some(a),
            _ => usage("Only one ledger can be checked at a time"),
        }
    }
    let Some(path) = path else {
        usage("Name the ledger to check");
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("Could not read {path}: {e}");
            std::process::exit(1);
        }
    };
    let trusted = key.as_deref().map(|k| (SigAlg::MlDsa87, k));
    match verify_text(&text, trusted) {
        Ok(v) => {
            let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
            for e in &v.entries {
                *kinds.entry(e.kind.as_str()).or_default() += 1;
            }
            println!(
                "VALID: {} {}, head {}",
                v.entries.len(),
                if v.entries.len() == 1 {
                    "entry"
                } else {
                    "entries"
                },
                &to_hex(&v.head)[..16]
            );
            match &v.seal {
                Some(s) => println!(
                    "Sealed by {} key {}{}",
                    s.alg.name(),
                    &to_hex(&sha3_512(&[&s.public]))[..16],
                    if trusted.is_some() {
                        " (matches --key)"
                    } else {
                        " (pass --key to pin it)"
                    }
                ),
                None => println!("Not sealed: the chain is consistent but nothing vouches for it."),
            }
            for (k, n) in kinds {
                println!("  {k}: {n}");
            }
            let critical = v
                .entries
                .iter()
                .filter(|e| e.kind == "alarm.critical")
                .count();
            if critical > 0 {
                println!(
                    "{critical} critical alarm(s) recorded: read them before using these results."
                );
            }
        }
        Err(e) => {
            println!("INVALID: {e}");
            std::process::exit(1);
        }
    }
}
