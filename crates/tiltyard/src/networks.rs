//! The Networks screen: the emulator's self-check, handshakes measured over
//! emulated profiles, and page loads in Chrome, read from data/netem,
//! data/emulated and data/pageloads. As on the Results screen, every run is
//! shown with the checks that say whether its numbers are still the ones
//! its seal fixed.

use crate::api::{cells, fail, listing, ok, read_capped, reading, safe_name, table, Shared};
use axum::body::Body;
use axum::extract::State;
use axum::http::{Response, StatusCode};
use caltrop_core::hash::sha3_512;
use caltrop_core::ledger::{to_hex, verify_text};
use caltrop_core::stats::median;
use serde_json::{json, Map, Value};
use std::path::Path;

const PAGE_DIR: &str = "pageloads";
const EMULATED_DIR: &str = "emulated";
const NETEM_DIR: &str = "netem";

fn text(path: &Path) -> Option<String> {
    read_capped(path).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// `name` for a tier or baseline label.
fn arm_name(label: &str) -> String {
    match label {
        "tls" => "TLS 1.3 X25519MLKEM768".into(),
        "tls-classic" => "TLS 1.3 X25519".into(),
        t => format!("Tier {t}"),
    }
}

fn field<'a>(data: &'a str, key: &str) -> Option<&'a str> {
    data.split(' ').find_map(|kv| kv.strip_prefix(key))
}

fn page_runs(root: &Path) -> Vec<String> {
    listing(root, PAGE_DIR, ".csv")
        .into_iter()
        .map(|(n, _)| n)
        .filter(|n| n.starts_with("pageloads-") && !n.ends_with("-summary.csv"))
        .collect()
}

fn shots(root: &Path, stem: &str) -> Vec<String> {
    let dir = root
        .join("data")
        .join(PAGE_DIR)
        .join(format!("{stem}-shots"));
    let Ok(rd) = std::fs::read_dir(dir) else {
        return vec![];
    };
    let mut v: Vec<String> = rd
        .flatten()
        .filter_map(|d| d.file_name().into_string().ok())
        .filter(|n| safe_name(n) && n.ends_with(".jpg"))
        .collect();
    v.sort();
    v
}

/// One page-load run: its summary rows, what it measured, and whether the
/// per-load file, the summary and each screenshot still carry the hashes
/// the seal fixed.
fn page_report(root: &Path, name: &str) -> Value {
    let dir = root.join("data").join(PAGE_DIR);
    let stem = name.trim_end_matches(".csv");
    let loads_csv = read_capped(&dir.join(name)).unwrap_or_default();
    let summary_name = format!("{stem}-summary.csv");
    let summary_bytes = read_capped(&dir.join(&summary_name)).unwrap_or_default();
    let summary = String::from_utf8_lossy(&summary_bytes).into_owned();
    let mut rows = table(&summary);
    for r in &mut rows {
        if let Some(l) = r.get("tier").and_then(Value::as_str).map(str::to_string) {
            r.insert("arm".into(), json!(arm_name(&l)));
        }
    }
    let loads = table(&String::from_utf8_lossy(&loads_csv));
    let counted: Vec<&Map<String, Value>> = loads
        .iter()
        .filter(|r| r.get("warmup").and_then(Value::as_str) == Some("false"))
        .collect();
    let failed = counted
        .iter()
        .filter(|r| r.get("ok").and_then(Value::as_str) != Some("true"))
        .count();
    let misses: f64 = counted
        .iter()
        .filter_map(|r| r.get("misses").and_then(Value::as_f64))
        .sum();
    let requests: f64 = counted
        .iter()
        .filter_map(|r| r.get("requests").and_then(Value::as_f64))
        .sum();
    let shot_files = shots(root, stem);
    let mut seal = json!({ "valid": false, "error": "no ledger beside this run" });
    let mut plan = String::new();
    let mut browser = String::new();
    let mut sites: Vec<String> = Vec::new();
    let mut profiles = Map::new();
    let mut shots_out: Vec<Value> = shot_files
        .iter()
        .map(|f| json!({ "file": f, "intact": null }))
        .collect();
    if let Some(t) = text(&dir.join(format!("{stem}.ledger"))) {
        seal = match verify_text(&t, None) {
            Err(e) => json!({ "valid": false, "error": e.to_string() }),
            Ok(v) => {
                let entry = |kind: &str| v.entries.iter().find(|e| e.kind == kind);
                let sealed_hash = |kind: &str| {
                    entry(kind)
                        .and_then(|e| field(&e.data, "sha3-512="))
                        .map(str::to_string)
                };
                if let Some(e) = entry("run.start") {
                    plan = e.data.clone();
                    browser = field(&e.data, "browser=").unwrap_or("").to_string();
                }
                for e in v.entries.iter().filter(|e| e.kind == "run.site") {
                    sites.push(e.data.clone());
                }
                profiles = profile_names(&v.entries);
                for s in &mut shots_out {
                    let f = s["file"].as_str().unwrap_or("").to_string();
                    let want = v.entries.iter().find_map(|e| {
                        (e.kind == "pageload.screenshot"
                            && field(&e.data, "file=") == Some(f.as_str()))
                        .then(|| field(&e.data, "sha3-512=").unwrap_or("").to_string())
                    });
                    let path = dir.join(format!("{stem}-shots")).join(&f);
                    s["intact"] = match (want, read_capped(&path)) {
                        (Some(w), Some(b)) => json!(to_hex(&sha3_512(&[&b])) == w),
                        (None, _) => json!(false),
                        (_, None) => Value::Null,
                    };
                }
                json!({
                    "valid": true,
                    "entries": v.entries.len(),
                    "key": v.seal.as_ref().map(|s| to_hex(&sha3_512(&[&s.public])[..8])),
                    "loadsIntact": sealed_hash("pageload.results")
                        .map(|h| h == to_hex(&sha3_512(&[&loads_csv]))),
                    "summaryIntact": sealed_hash("pageload.summary")
                        .map(|h| h == to_hex(&sha3_512(&[&summary_bytes]))),
                })
            }
        };
    }
    json!({
        "file": name, "plan": plan, "browser": browser, "sites": sites, "profiles": profiles,
        "rows": rows, "seal": seal, "shots": shots_out,
        "loads": { "total": loads.len(), "counted": counted.len(), "failed": failed,
                   "requests": requests, "misses": misses },
    })
}

/// The newest emulated handshake run: medians per profile and tier.
fn emulated_report(root: &Path) -> Value {
    let Some((name, _)) = listing(root, EMULATED_DIR, ".csv").into_iter().next() else {
        return Value::Null;
    };
    let Some(t) = text(&root.join("data").join(EMULATED_DIR).join(&name)) else {
        return json!({ "file": name, "error": "too large to read here" });
    };
    let cells: Vec<Value> = cells(&table(&t))
        .iter()
        .map(|c| {
            json!({ "profile": c.profile, "tier": c.arm, "arm": arm_name(&c.arm),
                    "connectMs": median(&c.connect), "firstByteMs": median(&c.first_byte),
                    "ok": c.ok, "n": c.n })
        })
        .collect();
    let mut profiles = Map::new();
    let sealed = text(
        &root
            .join("data")
            .join(EMULATED_DIR)
            .join(name.replace(".csv", ".ledger")),
    )
    .map(|t| {
        let Ok(v) = verify_text(&t, None) else {
            return false;
        };
        profiles = profile_names(&v.entries);
        true
    });
    json!({ "file": name, "cells": cells, "sealed": sealed, "profiles": profiles })
}

/// Profile keys and their display names, from a verified ledger's
/// `netem.profile` entries.
fn profile_names(entries: &[caltrop_core::ledger::Entry]) -> Map<String, Value> {
    let mut out = Map::new();
    for e in entries.iter().filter(|e| e.kind == "netem.profile") {
        if let (Some(k), Some((_, n))) = (field(&e.data, "profile="), e.data.split_once(" name=")) {
            out.insert(k.to_string(), json!(n));
        }
    }
    out
}

/// The newest emulator self-check.
fn check_report(root: &Path) -> Value {
    let Some((name, _)) = listing(root, NETEM_DIR, ".csv")
        .into_iter()
        .find(|(n, _)| n.starts_with("check-"))
    else {
        return Value::Null;
    };
    let dir = root.join("data").join(NETEM_DIR);
    let Some(bytes) = read_capped(&dir.join(&name)) else {
        return json!({ "file": name, "error": "too large to read here" });
    };
    let ledger = text(&dir.join(name.replace(".csv", ".ledger")));
    let (valid, intact) = match ledger.as_deref().map(|t| verify_text(t, None)) {
        Some(Ok(v)) => {
            let want = v
                .entries
                .iter()
                .find(|e| e.kind == "netem.results")
                .and_then(|e| field(&e.data, "sha3-512="))
                .map(str::to_string);
            (true, want.map(|w| w == to_hex(&sha3_512(&[&bytes]))))
        }
        _ => (false, None),
    };
    json!({ "file": name, "rows": table(&String::from_utf8_lossy(&bytes)), "sealed": valid, "intact": intact })
}

/// `GET /api/networks`, or `?run=NAME` for an older page-load run.
pub async fn networks(State(e): Shared, uri: axum::http::Uri) -> Response<Body> {
    let wanted: Option<String> = uri.query().and_then(|q| {
        q.split('&')
            .find_map(|kv| kv.strip_prefix("run="))
            .map(str::to_string)
    });
    let report = reading(&e, move |en| {
        let runs = page_runs(&en.root);
        let chosen = match wanted {
            Some(r) if runs.contains(&r) => Some(r),
            Some(_) => return None,
            None => runs.first().cloned(),
        };
        Some(json!({
            "pageRuns": runs,
            "pageRun": chosen.map(|n| page_report(&en.root, &n)),
            "emulated": emulated_report(&en.root),
            "check": check_report(&en.root),
        }))
    });
    match report.await {
        Ok(Some(v)) => ok(v),
        Ok(None) => fail(StatusCode::NOT_FOUND, "unknown run"),
        Err(resp) => resp,
    }
}

fn base64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = u32::from(c[0]) << 16
            | u32::from(*c.get(1).unwrap_or(&0)) << 8
            | u32::from(*c.get(2).unwrap_or(&0));
        out.push(A[(n >> 18) as usize & 63] as char);
        out.push(A[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            A[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            A[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// `GET /api/shot?run=NAME&file=FILE`: one screenshot as a data URL, which
/// the page's content policy allows as an image. Only names the folder
/// listing produced are opened.
pub async fn shot(State(e): Shared, uri: axum::http::Uri) -> Response<Body> {
    let q = uri.query().unwrap_or("");
    let get = |k: &str| {
        q.split('&')
            .find_map(|kv| kv.strip_prefix(k))
            .map(str::to_string)
    };
    let (Some(run), Some(file)) = (get("run="), get("file=")) else {
        return fail(StatusCode::BAD_REQUEST, "run and file are needed");
    };
    let picture = reading(&e, move |en| {
        if !page_runs(&en.root).contains(&run) {
            return None;
        }
        let stem = run.trim_end_matches(".csv").to_string();
        if !shots(&en.root, &stem).contains(&file) {
            return None;
        }
        let path = en
            .root
            .join("data")
            .join(PAGE_DIR)
            .join(format!("{stem}-shots"))
            .join(&file);
        read_capped(&path).map(
            |b| json!({ "file": file, "data": format!("data:image/jpeg;base64,{}", base64(&b)) }),
        )
    });
    match picture.await {
        Ok(Some(v)) => ok(v),
        Ok(None) => fail(StatusCode::NOT_FOUND, "unknown screenshot"),
        Err(resp) => resp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arms_are_named_and_pictures_encoded() {
        assert_eq!(arm_name("tls"), "TLS 1.3 X25519MLKEM768");
        assert_eq!(arm_name("0m"), "Tier 0m");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64(b"foob"), "Zm9vYg==");
    }

    #[test]
    fn an_emulated_run_names_its_profiles_from_the_sealed_ledger() {
        let root = std::env::temp_dir().join(format!("tiltyard-emu-{}", std::process::id()));
        let dir = root.join("data").join(EMULATED_DIR);
        std::fs::create_dir_all(&dir).unwrap();
        let rows = "profile,offered,warmup,ok,connect_ms,first_byte_ms\nmobile,4,false,true,700,820\nmobile,4,false,true,720,840\nmobile,tls,false,true,66,130\nmobile,4,true,true,900,999\n";
        std::fs::write(dir.join("1797000000-this-computer.csv"), rows).unwrap();
        let mut l = caltrop_core::ledger::Ledger::new();
        l.append(
            1,
            "netem.profile",
            "profile=mobile rtt_ms=60 name=Mobile-like",
        )
        .unwrap();
        let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
        let key = caltrop_core::alg::sig_keygen(caltrop_core::alg::SigAlg::MlDsa87, &mut rng);
        std::fs::write(
            dir.join("1797000000-this-computer.ledger"),
            l.to_text(Some(&l.seal(&key).unwrap())),
        )
        .unwrap();
        let r = emulated_report(&root);
        assert_eq!(r["sealed"], json!(true));
        assert_eq!(r["profiles"]["mobile"], json!("Mobile-like"));
        let t4 = r["cells"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["tier"] == json!("4"))
            .unwrap()
            .clone();
        assert_eq!(t4["connectMs"], json!(710.0));
        assert_eq!(t4["n"], json!(2));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_page_load_run_reports_its_seal_and_notices_edits() {
        let root = std::env::temp_dir().join(format!("tiltyard-net-{}", std::process::id()));
        let dir = root.join("data").join(PAGE_DIR);
        std::fs::create_dir_all(dir.join("pageloads-20261214-000000Z-shots")).unwrap();
        let stem = "pageloads-20261214-000000Z";
        let loads = "run,site,profile,tier,round,warmup,ok,misses,requests\nr,\"https://a.test/\",mobile,4,1,false,true,0,12\n";
        let summary =
            "site,profile,tier,n,ok,lcp_median_ms\n\"https://a.test/\",mobile,4,1,1,812.5\n";
        let shot = b"\xff\xd8jpeg";
        std::fs::write(dir.join(format!("{stem}.csv")), loads).unwrap();
        std::fs::write(dir.join(format!("{stem}-summary.csv")), summary).unwrap();
        std::fs::write(
            dir.join(format!("{stem}-shots"))
                .join("a_mobile_tier-4.jpg"),
            shot,
        )
        .unwrap();
        let mut l = caltrop_core::ledger::Ledger::new();
        let h = |b: &[u8]| to_hex(&sha3_512(&[b]));
        l.append(1, "run.start", "sites=1 browser=Chrome/1 os=test")
            .unwrap();
        l.append(
            2,
            "netem.profile",
            "profile=mobile rtt_ms=60 name=Mobile-like",
        )
        .unwrap();
        l.append(
            3,
            "pageload.results",
            &format!("file={stem}.csv rows=1 sha3-512={}", h(loads.as_bytes())),
        )
        .unwrap();
        l.append(
            4,
            "pageload.summary",
            &format!("file={stem}-summary.csv sha3-512={}", h(summary.as_bytes())),
        )
        .unwrap();
        l.append(
            5,
            "pageload.screenshot",
            &format!("file=a_mobile_tier-4.jpg sha3-512={}", h(shot)),
        )
        .unwrap();
        let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
        let key = caltrop_core::alg::sig_keygen(caltrop_core::alg::SigAlg::MlDsa87, &mut rng);
        std::fs::write(
            dir.join(format!("{stem}.ledger")),
            l.to_text(Some(&l.seal(&key).unwrap())),
        )
        .unwrap();
        assert_eq!(page_runs(&root), vec![format!("{stem}.csv")]);
        let r = page_report(&root, &format!("{stem}.csv"));
        assert_eq!(r["seal"]["valid"], json!(true));
        assert_eq!(r["seal"]["loadsIntact"], json!(true));
        assert_eq!(r["seal"]["summaryIntact"], json!(true));
        assert_eq!(r["shots"][0]["intact"], json!(true));
        assert_eq!(r["rows"][0]["arm"], json!("Tier 4"));
        assert_eq!(r["profiles"]["mobile"], json!("Mobile-like"));
        assert_eq!(r["loads"]["counted"], json!(1));
        std::fs::write(
            dir.join(format!("{stem}-summary.csv")),
            summary.replace("812.5", "512.5"),
        )
        .unwrap();
        let r = page_report(&root, &format!("{stem}.csv"));
        assert_eq!(r["seal"]["summaryIntact"], json!(false));
        let _ = std::fs::remove_dir_all(&root);
    }
}
