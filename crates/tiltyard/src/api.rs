//! The engine behind Tiltyard's API. Every handler validates its input
//! against a closed set (tier labels, family tags, file names that exist in
//! one of the fixed results folders) before doing any work.

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderValue, Response, StatusCode};
use axum::Json;
use caltrop_core::drill;
use caltrop_core::handshake::{plan, Level, ServerConfig};
use caltrop_core::hash::sha3_512;
use caltrop_core::ledger::{to_hex, verify_text};
use caltrop_core::params::{Family, FamilySet, ServerAuth, TierId, TIERS};
use caltrop_core::stats::median;
use caltrop_core::testing::{trace_handshake, Side, TestPki};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::SeedableRng;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Largest request body: a ledger of a long field run fits comfortably.
pub const MAX_BODY: usize = 8 * 1024 * 1024;
const LEDGER_DIRS: [&str; 9] = [
    "field",
    "server",
    "loopback",
    "benchmarks",
    "emulated",
    "pageloads",
    "netem",
    "archives",
    "profiles",
];
const PRIMER: &str = include_str!("../../../docs/learn.md");

pub struct Engine {
    pki: TestPki,
    server: ServerConfig,
    pub(crate) root: PathBuf,
    /// At most two pieces of heavy work run at once.
    slots: Arc<Semaphore>,
    registry: Value,
}

pub(crate) type Shared = State<Arc<Engine>>;

pub(crate) fn fail(status: StatusCode, msg: impl Into<String>) -> Response<Body> {
    let mut r = Response::new(Body::from(json!({ "error": msg.into() }).to_string()));
    *r.status_mut() = status;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r
}

pub(crate) fn ok(v: Value) -> Response<Body> {
    let mut r = Response::new(Body::from(v.to_string()));
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r
}

fn tags(set: FamilySet) -> Vec<&'static str> {
    set.families().iter().map(|f| f.tag()).collect()
}

fn parse_broken(list: &[String]) -> Option<FamilySet> {
    let mut s = FamilySet::EMPTY;
    for t in list {
        s.insert(Family::from_tag(t)?);
    }
    Some(s)
}

fn level(l: Level) -> &'static str {
    match l {
        Level::Initial => "initial",
        Level::Handshake => "handshake",
        Level::Application => "application",
    }
}

fn auth_name(a: &ServerAuth) -> &'static str {
    match a {
        ServerAuth::SignedChain { .. } => "signed chain",
        ServerAuth::SignedMtc { .. } => "signed landmark",
        ServerAuth::KemChain { .. } => "KEM chain",
        ServerAuth::KemMtc { .. } => "KEM landmark",
        ServerAuth::DualProofMtc { .. } => "dual proof landmark",
    }
}

/// The 29 break scenarios of the quantum era: a quantum computer alone, with
/// one more family, or with two more.
fn quantum_scenarios() -> Vec<FamilySet> {
    let pq = Family::POST_QUANTUM;
    let ecc = FamilySet::from_families(&[Family::EllipticCurve]);
    let mut v = vec![ecc];
    for f in pq {
        v.push(ecc.union(FamilySet::from_families(&[f])));
    }
    for i in 0..pq.len() {
        for j in (i + 1)..pq.len() {
            v.push(ecc.union(FamilySet::from_families(&[pq[i], pq[j]])));
        }
    }
    v
}

/// The signature scheme of a chain tier's certificates, or null for the
/// landmark tiers.
fn chain_signer(auth: &ServerAuth) -> Option<&'static str> {
    match *auth {
        ServerAuth::SignedChain { ca, .. } | ServerAuth::KemChain { ca, .. } => Some(ca.name),
        _ => None,
    }
}

fn build_registry() -> Value {
    let families: Vec<Value> = Family::ALL
        .iter()
        .map(|f| {
            let schemes: Vec<&str> = caltrop_core::alg::KemAlg::ALL
                .iter()
                .filter(|k| k.family() == *f)
                .map(|k| k.name())
                .chain(
                    caltrop_core::alg::SigAlg::ALL
                        .iter()
                        .filter(|s| s.family() == *f)
                        .map(|s| s.name()),
                )
                .collect();
            json!({ "tag": f.tag(), "name": f.to_string(), "schemes": schemes,
                    "quantumBroken": *f == Family::EllipticCurve })
        })
        .collect();
    let scenarios = quantum_scenarios();
    let tiers: Vec<Value> = TIERS
        .iter()
        .map(|t| {
            let raw = t.raw_flights();
            let all = scenarios
                .iter()
                .filter(|b| t.expected(**b).all_hold())
                .count();
            let recorded = scenarios
                .iter()
                .filter(|b| t.expected(**b).later_break_secrecy)
                .count();
            let auth = scenarios
                .iter()
                .filter(|b| t.expected(**b).authentication)
                .count();
            json!({
                "id": t.id.label(),
                "description": t.description,
                "strength": t.id.strength_rank(),
                "auth": auth_name(&t.auth),
                "ephemeral": t.ephemeral.iter().map(|k| k.name).collect::<Vec<_>>(),
                "static": t.auth.static_kems().iter().map(|k| k.name).collect::<Vec<_>>(),
                "leaf": t.auth.leaf().map(|l| l.name),
                "landmark": t.auth.landmark_signers().iter().map(|s| s.name).collect::<Vec<_>>(),
                "chain": chain_signer(&t.auth),
                "raw": { "clientFirst": raw.client_first, "serverFirst": raw.server_first,
                         "clientLater": raw.client_later },
                "families": { "keyExchange": tags(t.key_exchange_families()),
                              "binding": tags(t.binding_families()),
                              "proof": tags(t.proof_families()) },
                "coverage": { "scenarios": scenarios.len(), "allHold": all,
                              "recorded": recorded, "authentication": auth },
            })
        })
        .collect();
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "families": families,
        "tiers": tiers,
        "proofEstimate": caltrop_core::params::MTC_PROOF_ESTIMATE,
    })
}

impl Engine {
    pub fn new(root: PathBuf) -> Engine {
        use rand::TryRng as _;
        let mut seed = [0u8; 32];
        SysRng
            .try_fill_bytes(&mut seed)
            .expect("the system generator works");
        // One seed, two identical generations: the attacker's view of the
        // PKI for drills, and the honest server's own copy. They run side by
        // side, since each needs SQIsign-V key generation and the landmark's
        // SLH-DSA and SQIsign signatures, about half a second of work.
        let gen = || {
            TestPki::generate(
                "caltrop.test",
                1024,
                &mut rand::rngs::StdRng::from_seed(seed),
            )
        };
        let (pki, twin) = std::thread::scope(|s| {
            let other = s.spawn(gen);
            let pki = gen();
            (pki, other.join().expect("PKI generation thread"))
        });
        seed.fill(0);
        let (server, _, _) = twin.into_server_config(&TierId::ALL);
        Engine {
            pki,
            server,
            root,
            slots: Arc::new(Semaphore::new(2)),
            registry: build_registry(),
        }
    }
}

pub async fn registry(State(e): Shared) -> Response<Body> {
    ok(e.registry.clone())
}

#[derive(Deserialize)]
pub struct TierRequest {
    tier: String,
}

/// Runs `work` away from the async workers. The slot stays with the work,
/// so a request that is abandoned halfway still counts until its work ends.
async fn in_slot<T: Send + 'static>(
    e: &Arc<Engine>,
    slot: OwnedSemaphorePermit,
    work: impl FnOnce(&Engine) -> T + Send + 'static,
) -> Result<T, Response<Body>> {
    let engine = e.clone();
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        work(&engine)
    })
    .await
    .map_err(|_| {
        fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the engine stopped unexpectedly",
        )
    })
}

/// For handshakes and drills, which are refused while both slots are taken.
async fn heavy<T: Send + 'static>(
    e: &Arc<Engine>,
    work: impl FnOnce(&Engine) -> T + Send + 'static,
) -> Result<T, Response<Body>> {
    match e.slots.clone().try_acquire_owned() {
        Ok(slot) => in_slot(e, slot, work).await,
        Err(_) => Err(fail(
            StatusCode::TOO_MANY_REQUESTS,
            "the engine is busy; try again in a moment",
        )),
    }
}

/// For reading and checking results, which wait for a slot instead.
pub(crate) async fn reading<T: Send + 'static>(
    e: &Arc<Engine>,
    work: impl FnOnce(&Engine) -> T + Send + 'static,
) -> Result<T, Response<Body>> {
    let slot = e
        .slots
        .clone()
        .acquire_owned()
        .await
        .expect("the slots are never closed");
    in_slot(e, slot, work).await
}

pub async fn handshake(State(e): Shared, Json(req): Json<TierRequest>) -> Response<Body> {
    let Some(t) = TierId::from_label(&req.tier) else {
        return fail(StatusCode::BAD_REQUEST, "unknown tier");
    };
    let result = heavy(&e, move |en| {
        let mut rng = UnwrapErr(SysRng);
        trace_handshake(
            en.pki.client_config(&[t], None),
            en.server.clone(),
            &mut rng,
        )
    })
    .await;
    let trace = match result {
        Ok(Ok(trace)) => trace,
        Ok(Err(err)) => return fail(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
        Err(resp) => return resp,
    };
    let p = plan(t);
    let steps: Vec<Value> = trace
        .steps
        .iter()
        .map(|s| {
            json!({
                "side": if s.side == Side::Client { "client" } else { "server" },
                "micros": s.micros as u64,
                "keys": s.keys,
                "sent": s.sent.iter().map(|m| json!({
                    "name": m.name, "level": level(m.level), "total": m.total, "crypto": m.crypto
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    ok(json!({
        "tier": t.label(),
        "kem": p.auth.is_kem(),
        "signs": p.auth.signs(),
        "steps": steps,
        "transcript": to_hex(&trace.client.transcript_hash[..8]),
        "agree": trace.client.secrets == trace.server.secrets
            && trace.client.transcript_hash == trace.server.transcript_hash,
    }))
}

#[derive(Deserialize)]
pub struct BreakRequest {
    #[serde(default)]
    tier: Option<String>,
    broken: Vec<String>,
}

pub async fn expect(Json(req): Json<BreakRequest>) -> Response<Body> {
    let Some(broken) = parse_broken(&req.broken) else {
        return fail(StatusCode::BAD_REQUEST, "unknown family tag");
    };
    let closed = broken.closure();
    let tiers: Vec<Value> = TIERS
        .iter()
        .map(|t| {
            let x = t.expected(closed);
            json!({ "id": t.id.label(), "authentication": x.authentication,
                    "activeSecrecy": x.active_secrecy, "laterSecrecy": x.later_break_secrecy })
        })
        .collect();
    ok(
        json!({ "closed": tags(closed), "implied": tags(FamilySet(closed.0 & !broken.0)), "tiers": tiers }),
    )
}

pub async fn drill(State(e): Shared, Json(req): Json<BreakRequest>) -> Response<Body> {
    let Some(t) = req.tier.as_deref().and_then(TierId::from_label) else {
        return fail(StatusCode::BAD_REQUEST, "unknown tier");
    };
    let Some(broken) = parse_broken(&req.broken) else {
        return fail(StatusCode::BAD_REQUEST, "unknown family tag");
    };
    let started = Instant::now();
    let result = heavy(&e, move |en| {
        let mut rng = UnwrapErr(SysRng);
        drill::run(&en.pki, &en.server, t, broken, &mut rng)
    })
    .await;
    let report = match result {
        Ok(Ok(r)) => r,
        Ok(Err(err)) => return fail(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
        Err(resp) => return resp,
    };
    let attempt = |a: &drill::Attempt| json!({ "route": a.route, "attempted": a.attempted, "succeeded": a.succeeded, "detail": a.detail });
    ok(json!({
        "tier": t.label(),
        "broken": tags(report.broken),
        "routes": report.routes.iter().map(attempt).collect::<Vec<_>>(),
        "impersonated": report.impersonated,
        "recording": attempt(&report.recording),
        "expected": { "authentication": report.expected.authentication,
                      "laterSecrecy": report.expected.later_break_secrecy },
        "agrees": report.agrees(),
        "millis": started.elapsed().as_millis() as u64,
    }))
}

pub(crate) fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub(crate) fn listing(root: &std::path::Path, dir: &str, ext: &str) -> Vec<(String, u64)> {
    let Ok(rd) = std::fs::read_dir(root.join("data").join(dir)) else {
        return vec![];
    };
    let mut v: Vec<(String, u64)> = rd
        .flatten()
        .filter(|d| d.file_type().map(|t| t.is_file()).unwrap_or(false))
        .filter_map(|d| {
            let name = d.file_name().into_string().ok()?;
            let size = d.metadata().ok()?.len();
            (safe_name(&name) && name.ends_with(ext)).then_some((name, size))
        })
        .collect();
    v.sort();
    v.reverse();
    v
}

pub async fn ledgers(State(e): Shared) -> Response<Body> {
    let files: Vec<Value> = LEDGER_DIRS
        .iter()
        .flat_map(|d| {
            listing(&e.root, d, ".ledger")
                .into_iter()
                .map(move |(n, s)| json!({ "dir": d, "name": n, "bytes": s }))
        })
        .collect();
    ok(json!({ "files": files }))
}

fn ledger_report(text: &str) -> Value {
    match verify_text(text, None) {
        Ok(v) => {
            let entries: Vec<Value> = v
                .entries
                .iter()
                .map(|en| {
                    json!({ "seq": en.seq, "time": en.unix_ms, "kind": en.kind,
                                  "data": en.data, "hash": to_hex(&en.hash[..6]) })
                })
                .collect();
            json!({
                "valid": true,
                "entries": entries,
                "head": to_hex(&v.head[..8]),
                "seal": v.seal.map(|s| json!({
                    "alg": s.alg.name(),
                    "key": to_hex(&sha3_512(&[&s.public])[..8]),
                    "count": s.count,
                })),
            })
        }
        Err(err) => {
            // Locate the first line that breaks, so the interface can point
            // at it instead of only saying no. Once a line is bad every
            // longer piece of the file fails too, so halving finds it.
            let lines: Vec<&str> = text.lines().collect();
            let (mut good, mut bad) = (0, lines.len());
            while bad - good > 1 {
                let middle = good + (bad - good) / 2;
                if verify_text(&lines[..middle].join("\n"), None).is_ok() {
                    good = middle;
                } else {
                    bad = middle;
                }
            }
            json!({ "valid": false, "error": err.to_string(), "firstBadLine": bad,
                    "lines": lines.len() })
        }
    }
}

pub async fn ledger_file(
    State(e): Shared,
    Path((dir, name)): Path<(String, String)>,
) -> Response<Body> {
    if !LEDGER_DIRS.contains(&dir.as_str()) || !safe_name(&name) {
        return fail(StatusCode::BAD_REQUEST, "unknown ledger");
    }
    // Only a name that the folder listing itself produced is opened.
    let known = listing(&e.root, &dir, ".ledger")
        .into_iter()
        .find(|(n, _)| *n == name);
    let Some((n, size)) = known else {
        return fail(StatusCode::NOT_FOUND, "unknown ledger");
    };
    if size as usize > MAX_BODY {
        return fail(
            StatusCode::PAYLOAD_TOO_LARGE,
            "ledger too large to check here",
        );
    }
    let report = reading(&e, move |en| {
        std::fs::read_to_string(en.root.join("data").join(&dir).join(&n))
            .map(|text| ledger_report(&text))
    });
    match report.await {
        Ok(Ok(v)) => ok(v),
        Ok(Err(err)) => fail(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
        Err(resp) => resp,
    }
}

pub async fn verify_ledger(State(e): Shared, body: String) -> Response<Body> {
    match reading(&e, move |_| ledger_report(&body)).await {
        Ok(v) => ok(v),
        Err(resp) => resp,
    }
}

/// Splits one CSV line as the project's tools write them: text fields may be
/// quoted, with inner quotes doubled, and nothing else needs undoing.
fn csv_fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            ('"', _) => quoted = !quoted,
            (',', false) => out.push(std::mem::take(&mut cur)),
            (c, _) => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// Columns that hold labels, never numbers, even when they look like one
/// (Tier 4's label is `4`).
const TEXT: [&str; 12] = [
    "site",
    "profile",
    "tier",
    "offered",
    "warmup",
    "ok",
    "error",
    "run",
    "key",
    "name",
    "passed",
    "mtu_enforced",
];

/// Rows of a CSV as objects keyed by its header.
pub(crate) fn table(csv: &str) -> Vec<Map<String, Value>> {
    let mut lines = csv.lines();
    let Some(head) = lines.next() else {
        return vec![];
    };
    let names = csv_fields(head);
    lines
        .filter(|l| !l.is_empty())
        .map(|l| {
            names
                .iter()
                .zip(csv_fields(l))
                .map(|(k, v)| {
                    let value = if TEXT.contains(&k.as_str()) {
                        Value::String(v)
                    } else {
                        v.parse::<f64>()
                            .ok()
                            .filter(|x| x.is_finite())
                            .map_or(Value::String(v), |x| json!(x))
                    };
                    (k.clone(), value)
                })
                .collect()
        })
        .collect()
}

/// One arm of a run that caltrop-client wrote, on one profile if the run was
/// emulated, gathered from its counted connections.
#[derive(Default)]
pub(crate) struct Cell {
    pub(crate) profile: String,
    pub(crate) arm: String,
    pub(crate) connect: Vec<f64>,
    pub(crate) first_byte: Vec<f64>,
    pub(crate) rtt: Vec<f64>,
    pub(crate) ok: usize,
    pub(crate) n: usize,
}

/// The arms of a run in the order in which they first appear. Warm-up rounds
/// are on file for completeness and never count.
pub(crate) fn cells(rows: &[Map<String, Value>]) -> Vec<Cell> {
    let mut cells: Vec<Cell> = Vec::new();
    for r in rows {
        let label = |key: &str| r.get(key).and_then(Value::as_str).unwrap_or("");
        if label("warmup") == "true" {
            continue;
        }
        let (profile, arm) = (label("profile"), label("offered"));
        let i = cells
            .iter()
            .position(|c| c.profile == profile && c.arm == arm)
            .unwrap_or_else(|| {
                cells.push(Cell {
                    profile: profile.to_string(),
                    arm: arm.to_string(),
                    ..Cell::default()
                });
                cells.len() - 1
            });
        let c = &mut cells[i];
        c.n += 1;
        if label("ok") == "true" {
            c.ok += 1;
            let ms = |key: &str| r.get(key).and_then(Value::as_f64);
            c.connect.extend(ms("connect_ms"));
            c.first_byte.extend(ms("first_byte_ms"));
            c.rtt.extend(ms("rtt_ms"));
        }
    }
    cells
}

/// The newest field run, with medians over its counted connections.
fn field_report(root: &std::path::Path) -> Value {
    let Some((name, _)) = listing(root, FIELD_DIR, ".csv").into_iter().next() else {
        return Value::Null;
    };
    let Some(bytes) = read_capped(&root.join("data").join(FIELD_DIR).join(&name)) else {
        return json!({ "file": name, "error": "too large to read here" });
    };
    let rows = table(&String::from_utf8_lossy(&bytes));
    let label = |key: &str| {
        rows.first()
            .and_then(|r| r.get(key))
            .and_then(Value::as_str)
            .unwrap_or("")
    };
    let tiers: Vec<Value> = cells(&rows)
        .iter()
        .map(|c| {
            json!({ "tier": c.arm, "ok": c.ok, "n": c.n,
                    "connectMs": median(&c.connect), "rttMs": median(&c.rtt) })
        })
        .collect();
    json!({ "file": name, "vantage": label("vantage"), "server": label("server"), "tiers": tiers })
}

pub async fn field(State(e): Shared) -> Response<Body> {
    match reading(&e, |en| field_report(&en.root)).await {
        Ok(v) => ok(json!({ "run": v })),
        Err(resp) => resp,
    }
}

/// Where the client's field runs live, under data.
const FIELD_DIR: &str = "field";
/// Where benchmark runs and claims logs live, under data.
const BENCH_DIR: &str = "benchmarks";

pub(crate) fn read_capped(path: &std::path::Path) -> Option<Vec<u8>> {
    let size = std::fs::metadata(path).ok()?.len();
    if size as usize > MAX_BODY {
        return None;
    }
    std::fs::read(path).ok()
}

/// Summary CSVs of benchmark runs, newest first.
fn bench_runs(root: &std::path::Path) -> Vec<String> {
    listing(root, BENCH_DIR, ".csv")
        .into_iter()
        .map(|(n, _)| n)
        .filter(|n| n.starts_with("bench_") && !n.ends_with("_samples.csv"))
        .collect()
}

fn number(s: &str) -> Value {
    s.parse::<f64>().map_or(Value::Null, |v| json!(v))
}

/// One benchmark run, with three checks a reader can trust: the ledger's
/// chain and seal verify, every summary row in the CSV is one the ledger
/// sealed, and the raw-samples file still has the hash the ledger sealed.
fn bench_report(root: &std::path::Path, name: &str) -> Value {
    let dir = root.join("data").join(BENCH_DIR);
    let stem = name.trim_end_matches(".csv");
    let text =
        |file: &str| read_capped(&dir.join(file)).map(|b| String::from_utf8_lossy(&b).into_owned());
    let csv = text(name).unwrap_or_default();
    let csv_lines: Vec<&str> = csv.lines().skip(1).filter(|l| !l.is_empty()).collect();
    let rows: Vec<Value> = csv_lines
        .iter()
        .filter_map(|line| {
            let f = csv_fields(line);
            (f.len() == 13).then(|| {
                json!({
                    "group": f[0], "subject": f[1], "measure": f[2], "unit": f[3],
                    "n": f[4].parse::<u64>().unwrap_or(0),
                    "median": number(&f[5]), "low": number(&f[6]), "high": number(&f[7]),
                    "p10": number(&f[8]), "p90": number(&f[9]), "mean": number(&f[10]),
                    "min": number(&f[11]), "max": number(&f[12]),
                })
            })
        })
        .collect();
    let report = text(&format!("{stem}.txt")).unwrap_or_default();
    // Below its title a report says who ran it and where, which build it was
    // and what it measured.
    let head: Vec<&str> = report.lines().skip(1).take(3).collect();
    let line = |i: usize| head.get(i).copied().unwrap_or("");
    let mut samples = Value::Null;
    let seal = match text(&format!("{stem}.ledger"))
        .as_deref()
        .map(|t| verify_text(t, None))
    {
        None => json!({ "valid": false, "error": "no ledger beside this run" }),
        Some(Err(err)) => json!({ "valid": false, "error": err.to_string() }),
        Some(Ok(v)) => {
            let sealed: Vec<&str> = v
                .entries
                .iter()
                .filter(|en| en.kind == "bench.result")
                .map(|en| en.data.as_str())
                .collect();
            if let Some(entry) = v.entries.iter().find(|en| en.kind == "bench.samples") {
                let field = |key: &str| {
                    entry
                        .data
                        .split(' ')
                        .find_map(|kv| kv.strip_prefix(key))
                        .unwrap_or("")
                        .to_string()
                };
                // The file opened is always the one named after this run,
                // never a name taken from the ledger's text.
                let file = format!("{stem}_samples.csv");
                let intact = read_capped(&dir.join(&file))
                    .map(|b| to_hex(&sha3_512(&[&b])) == field("sha3-512="));
                samples = json!({
                    "file": file,
                    "rows": field("rows=").parse::<u64>().ok(),
                    "intact": intact,
                });
            }
            json!({
                "valid": true,
                "entries": v.entries.len(),
                "key": v.seal.as_ref().map(|s| to_hex(&sha3_512(&[&s.public])[..8])),
                "rowsMatch": !sealed.is_empty() && sealed == csv_lines,
            })
        }
    };
    json!({
        "file": name, "machine": line(0), "build": line(1), "plan": line(2),
        "rows": rows, "seal": seal, "samples": samples,
    })
}

/// The newest claims log: how many test suites ran and passed, and the
/// drills' own summary lines.
fn claims_report(root: &std::path::Path) -> Value {
    let Some((name, _)) = listing(root, BENCH_DIR, ".log")
        .into_iter()
        .find(|(n, _)| n.starts_with("claims_"))
    else {
        return Value::Null;
    };
    let Some(bytes) = read_capped(&root.join("data").join(BENCH_DIR).join(&name)) else {
        return json!({ "file": name, "error": "too large to read here" });
    };
    let text = String::from_utf8_lossy(&bytes);
    let (mut suites, mut passed, mut failed) = (0u64, 0u64, 0u64);
    let mut drills = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.split("test result:").nth(1) {
            suites += 1;
            for part in rest.split(';') {
                let words: Vec<&str> = part.split_whitespace().collect();
                for (count, word) in words.iter().zip(words.iter().skip(1)) {
                    match *word {
                        "passed" => passed += count.parse::<u64>().unwrap_or(0),
                        "failed" => failed += count.parse::<u64>().unwrap_or(0),
                        _ => {}
                    }
                }
            }
        } else if line.contains("scenarios,") && drills.len() < 8 {
            drills.push(line.trim().to_string());
        }
    }
    json!({ "file": name, "suites": suites, "passed": passed, "failed": failed, "drills": drills })
}

/// `GET /api/results`, or `?run=NAME` for an older run. Only a name that
/// the folder listing itself produced is opened, so the parameter needs no
/// decoding: a safe name has no character that encoding would change.
pub async fn results(State(e): Shared, uri: axum::http::Uri) -> Response<Body> {
    let wanted: Option<String> = uri.query().and_then(|q| {
        q.split('&')
            .find_map(|kv| kv.strip_prefix("run="))
            .map(str::to_string)
    });
    let report = reading(&e, move |en| {
        let runs = bench_runs(&en.root);
        let chosen: Option<String> = match wanted {
            Some(r) if runs.contains(&r) => Some(r),
            Some(_) => return None,
            None => runs.first().cloned(),
        };
        let run = chosen.map(|n| bench_report(&en.root, &n));
        Some(json!({ "runs": runs, "run": run, "claims": claims_report(&en.root) }))
    });
    match report.await {
        Ok(Some(v)) => ok(v),
        Ok(None) => fail(StatusCode::NOT_FOUND, "unknown run"),
        Err(resp) => resp,
    }
}

pub async fn primer() -> Response<Body> {
    let mut r = Response::new(Body::from(PRIMER));
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/markdown; charset=utf-8"),
    );
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_benchmark_run_reports_its_seal_rows_and_samples_and_notices_edits() {
        let root = std::env::temp_dir().join(format!("tiltyard-results-{}", std::process::id()));
        let dir = root.join("data").join(BENCH_DIR);
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "bench_20261213-120000Z";
        let csv = "group,subject,measure,unit,n,median,median_low95,median_high95,p10,p90,mean,min,max\n\
                   capacity,Tier 4,server handshakes per second with 16 at once,per s,5,7.7,7.5,7.9,7.5,7.9,7.7,7.4,8.0\n";
        let samples = "group,subject,measure,unit,round,value\n\
                       capacity,Tier 4,server handshakes per second with 16 at once,per s,1,7.700000\n";
        let mut ledger = caltrop_core::ledger::Ledger::new();
        ledger.append(1, "run.start", "test").unwrap();
        for line in csv.lines().skip(1) {
            ledger.append(2, "bench.result", line).unwrap();
        }
        let hash = to_hex(&sha3_512(&[samples.as_bytes()]));
        let entry = format!("file={stem}_samples.csv rows=1 sha3-512={hash}");
        ledger.append(3, "bench.samples", &entry).unwrap();
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let key = caltrop_core::alg::sig_keygen(caltrop_core::alg::SigAlg::MlDsa87, &mut rng);
        let seal = ledger.seal(&key).unwrap();
        let write = |name: String, body: &str| std::fs::write(dir.join(name), body).unwrap();
        write(format!("{stem}.csv"), csv);
        write(format!("{stem}_samples.csv"), samples);
        write(format!("{stem}.ledger"), &ledger.to_text(Some(&seal)));
        write(
            format!("{stem}.txt"),
            "Caltrop benchmark, run 2026-12-13 12:00:00 UTC\nmachine\nbuild\nplan\n",
        );
        write(
            "claims_20261213-120500Z.log".into(),
            "test result: ok. 31 passed; 0 failed; 0 ignored\n\
             test result: FAILED. 4 passed; 1 failed; 0 ignored\n\
             Tier 4: 192 scenarios, impersonation in 36\n",
        );

        assert_eq!(bench_runs(&root), vec![format!("{stem}.csv")]);
        let r = bench_report(&root, &format!("{stem}.csv"));
        assert_eq!(r["seal"]["valid"], true);
        assert_eq!(r["seal"]["rowsMatch"], true);
        assert_eq!(r["samples"]["intact"], true);
        assert_eq!(r["rows"][0]["median"], 7.7);
        assert_eq!(
            (&r["machine"], &r["build"], &r["plan"]),
            (&json!("machine"), &json!("build"), &json!("plan"))
        );
        let c = claims_report(&root);
        assert_eq!(
            (&c["suites"], &c["passed"], &c["failed"]),
            (&json!(2), &json!(35), &json!(1))
        );
        assert_eq!(c["drills"][0], "Tier 4: 192 scenarios, impersonation in 36");

        // An edited number in either file shows at once.
        write(
            format!("{stem}.csv"),
            &csv.replace("5,7.7,7.5", "5,9.9,7.5"),
        );
        write(
            format!("{stem}_samples.csv"),
            &samples.replace("7.700000", "9.900000"),
        );
        let r = bench_report(&root, &format!("{stem}.csv"));
        assert_eq!(r["seal"]["valid"], true, "the ledger itself is untouched");
        assert_eq!(r["seal"]["rowsMatch"], false);
        assert_eq!(r["samples"]["intact"], false);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_newest_field_run_is_summed_up_without_its_warm_up() {
        let root = std::env::temp_dir().join(format!("tiltyard-field-{}", std::process::id()));
        let dir = root.join("data").join(FIELD_DIR);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(field_report(&root), Value::Null);
        std::fs::write(dir.join("1797000000-older.csv"), "vantage\nolder\n").unwrap();
        let rows = "vantage,server,offered,ok,connect_ms,rtt_ms,warmup\n\
                    \"Al-Khobar, Saudi Arabia\",\"192.0.2.1:4433\",4,true,900,150,true\n\
                    \"Al-Khobar, Saudi Arabia\",\"192.0.2.1:4433\",4,true,700,130,false\n\
                    \"Al-Khobar, Saudi Arabia\",\"192.0.2.1:4433\",tls,true,140,132,false\n\
                    \"Al-Khobar, Saudi Arabia\",\"192.0.2.1:4433\",4,false,,,false\n\
                    \"Al-Khobar, Saudi Arabia\",\"192.0.2.1:4433\",4,true,720,134,false\n";
        std::fs::write(dir.join("1797000001-newer.csv"), rows).unwrap();
        let r = field_report(&root);
        assert_eq!(
            r,
            json!({
                "file": "1797000001-newer.csv",
                "vantage": "Al-Khobar, Saudi Arabia",
                "server": "192.0.2.1:4433",
                "tiers": [
                    { "tier": "4", "ok": 2, "n": 3, "connectMs": 710.0, "rttMs": 132.0 },
                    { "tier": "tls", "ok": 1, "n": 1, "connectMs": 140.0, "rttMs": 132.0 },
                ],
            })
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_altered_ledger_is_reported_at_its_first_bad_line() {
        let mut ledger = caltrop_core::ledger::Ledger::new();
        for i in 0..200u64 {
            ledger
                .append(i, "bench.result", &format!("value {i}"))
                .unwrap();
        }
        let mut rng = rand::rngs::StdRng::seed_from_u64(2);
        let key = caltrop_core::alg::sig_keygen(caltrop_core::alg::SigAlg::MlDsa87, &mut rng);
        let text = ledger.to_text(Some(&ledger.seal(&key).unwrap()));
        assert_eq!(ledger_report(&text)["valid"], json!(true));
        for (from, to, line) in [
            ("value 0\t", "value x\t", 1),
            ("value 136\t", "value 163\t", 137),
            ("value 199\t", "value 198\t", 200),
            ("\nseal\t0105", "\nseal\t0104", 201),
        ] {
            assert_eq!(text.matches(from).count(), 1, "{from:?}");
            let r = ledger_report(&text.replace(from, to));
            assert_eq!(r["valid"], json!(false));
            assert_eq!(
                (&r["firstBadLine"], &r["lines"]),
                (&json!(line), &json!(201))
            );
        }
    }

    #[test]
    fn names_from_requests_cannot_escape_the_folder() {
        for bad in [
            "../etc/passwd",
            "..",
            ".hidden",
            "a/b",
            "a\\b",
            "x:y",
            "",
            "%2e%2e",
        ] {
            assert!(!safe_name(bad), "{bad}");
        }
        assert!(safe_name("1797112981-al-khobar-saudi-arabia.ledger"));
    }

    #[test]
    fn csv_lines_split_like_the_client_writes_them() {
        let f = csv_fields("1,\"Al-Khobar, Saudi Arabia\",\"a\"\"b\",3");
        assert_eq!(f, vec!["1", "Al-Khobar, Saudi Arabia", "a\"b", "3"]);
    }

    #[test]
    fn csv_tables_key_rows_by_header_and_keep_labels_as_text() {
        let t = table("site,profile,n\n\"https://a.test/x,y\",mobile,10\n");
        assert_eq!(t.len(), 1);
        assert_eq!(t[0]["site"], json!("https://a.test/x,y"));
        assert_eq!(t[0]["n"], json!(10.0));
        let t = table("tier,ok\n4,true\n");
        assert_eq!(t[0]["tier"], json!("4"));
    }

    #[test]
    fn the_quantum_era_has_29_scenarios_and_tier_four_tops_them() {
        assert_eq!(quantum_scenarios().len(), 29);
        let r = build_registry();
        let cov: Vec<u64> = r["tiers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["coverage"]["allHold"].as_u64().unwrap())
            .collect();
        assert_eq!(cov.last(), Some(&28));
        assert!(cov.iter().all(|c| *c <= 28));
    }
}
