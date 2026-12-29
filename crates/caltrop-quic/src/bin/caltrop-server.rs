//! Field-test server: Caltrop over QUIC with every tier, abuse limits on
//! by default and a sealed ledger of what it accepted and refused.
//!
//! On start it generates a fresh test PKI in memory (no secret ever touches
//! the disk) and writes the matching trust bundle for clients. Ctrl-C seals
//! the ledger and exits, and so does every other ordinary way of stopping a
//! server on a remote host: SIGTERM from `kill` or a service manager and
//! SIGHUP from a dropped SSH session on Unix, Ctrl-Break on Windows.
//!
//! Tier 4 handshakes that arrive while every SQIsign-V signing slot is busy
//! share the next signature (batch signing), and the ledger records how many
//! signatures covered how many handshakes.

use caltrop_core::alg::{self, SigAlg};
use caltrop_core::ledger::{to_hex, Ledger};
use caltrop_core::params::TierId;
use caltrop_core::testing::TestPki;
use caltrop_netem::record::{count, data_dir, now_ms, write_new};
use caltrop_quic::bundle;
use caltrop_quic::field::{self, Limits};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct Args {
    listen: SocketAddr,
    baseline_listen: Option<SocketAddr>,
    name: String,
    tiers: Vec<TierId>,
    bundle_out: PathBuf,
    ledger_dir: PathBuf,
    batch: usize,
    batch_signers: usize,
    seal_every: Option<Duration>,
    stop_file: Option<PathBuf>,
    limits: Limits,
    tuning: caltrop_quic::Tuning,
}

const HELP: &str = "Usage: caltrop-server [options]

  --listen ADDR          UDP address to listen on (default 0.0.0.0:4433)
  --baseline-listen ADDR UDP address of the TLS 1.3 calibration baseline
                         (default: the --listen host on port 4443; off to disable)
  --name NAME            server name clients will ask for (default caltrop.test)
  --tiers LIST           comma-separated tiers to offer (default all: 0,0m,1,2,3,4)
  --bundle-out FILE      where to write the trust bundle (default trust.bundle)
  --ledger-dir DIR       where the sealed ledger goes (default data/server)
  --batch N              assertions per landmark batch, sets proof depth (default 1024)
  --always-retry         send a Retry before every handshake
  --retry-above N        send a Retry once N handshakes are running (default 8)
  --max-handshakes N     refuse beyond N concurrent handshakes (default 32)
  --per-address N        handshakes per address per minute (default 600)
  --initial-window N     initial congestion window in bytes (default 12000, quinn's)
  --batch-signers N      SQIsign-V signatures under way at once; Tier 4 handshakes
                         that find them all busy share the next one (default half
                         the cores, at least 1; 0 signs every handshake alone)
  --seal-every HOURS     also seal the ledger every HOURS and carry on in a new one
                         chained to it, so a long campaign survives a crash or a
                         reboot (default: only when the server stops)
  --stop-file FILE       also stop and seal once FILE exists, so a script can end
                         a run without a console to press Ctrl-C in";

fn parse_tiers(s: &str) -> Result<Vec<TierId>, String> {
    if s == "all" {
        return Ok(TierId::ALL.to_vec());
    }
    s.split(',')
        .map(|t| TierId::from_label(t.trim()).ok_or(format!("unknown tier {t}")))
        .collect()
}

fn parse() -> Result<Args, String> {
    let mut a = Args {
        listen: "0.0.0.0:4433".parse().expect("valid default"),
        baseline_listen: None,
        name: "caltrop.test".into(),
        tiers: TierId::ALL.to_vec(),
        bundle_out: "trust.bundle".into(),
        ledger_dir: data_dir("server"),
        batch: 1024,
        batch_signers: caltrop_quic::default_batch_signers(),
        seal_every: None,
        stop_file: None,
        limits: Limits::default(),
        tuning: caltrop_quic::Tuning::default(),
    };
    let mut baseline_off = false;
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut val = || it.next().ok_or(format!("{flag} needs a value"));
        match flag.as_str() {
            "--listen" => a.listen = val()?.parse().map_err(|e| format!("--listen: {e}"))?,
            "--baseline-listen" => {
                let v = val()?;
                if v == "off" {
                    baseline_off = true;
                } else {
                    a.baseline_listen =
                        Some(v.parse().map_err(|e| format!("--baseline-listen: {e}"))?);
                }
            }
            "--name" => a.name = val()?,
            "--tiers" => a.tiers = parse_tiers(&val()?)?,
            "--bundle-out" => a.bundle_out = val()?.into(),
            "--ledger-dir" => a.ledger_dir = val()?.into(),
            "--batch" => a.batch = val()?.parse().map_err(|e| format!("--batch: {e}"))?,
            "--always-retry" => a.limits.always_retry = true,
            "--retry-above" => {
                a.limits.retry_above = val()?.parse().map_err(|e| format!("--retry-above: {e}"))?
            }
            "--max-handshakes" => {
                a.limits.max_handshakes = val()?
                    .parse()
                    .map_err(|e| format!("--max-handshakes: {e}"))?
            }
            "--per-address" => {
                a.limits.per_address = val()?.parse().map_err(|e| format!("--per-address: {e}"))?
            }
            "--initial-window" => {
                a.tuning.initial_window = Some(caltrop_quic::parse_initial_window(&val()?)?)
            }
            "--seal-every" => {
                let hours: f64 = val()?.parse().map_err(|e| format!("--seal-every: {e}"))?;
                if !(hours > 0.0 && hours <= 24.0 * 31.0) {
                    return Err("--seal-every must be more than 0 and at most 744 hours".into());
                }
                a.seal_every = Some(Duration::from_secs_f64(hours * 3600.0));
            }
            "--batch-signers" => {
                a.batch_signers = val()?
                    .parse()
                    .map_err(|e| format!("--batch-signers: {e}"))?;
                if a.batch_signers > 256 {
                    return Err("--batch-signers must be 0 to 256".into());
                }
            }
            "--stop-file" => a.stop_file = Some(val()?.into()),
            "--help" | "-h" => {
                println!("{HELP}");
                std::process::exit(0);
            }
            other => return Err(format!("unknown option {other}\n\n{HELP}")),
        }
    }
    caltrop_core::messages::check_server_name(&a.name).map_err(|e| format!("--name: {e}"))?;
    if !baseline_off && a.baseline_listen.is_none() {
        a.baseline_listen = Some(SocketAddr::new(a.listen.ip(), 4443));
    }
    if baseline_off {
        a.baseline_listen = None;
    } else {
        caltrop_quic::baseline::check_name(&a.name).map_err(|e| format!("--name: {e}"))?;
    }
    if a.tiers.is_empty() || a.limits.max_handshakes == 0 {
        return Err("at least one tier and one handshake slot are needed".into());
    }
    Ok(a)
}

/// Waits for a request to stop and names it, so the ledger is sealed
/// whichever way the run ends. Closing a Windows console window is the one
/// ordinary exit that cannot be caught in time.
async fn stop_requested() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let (Ok(mut term), Ok(mut hup)) = (
            signal(SignalKind::terminate()),
            signal(SignalKind::hangup()),
        ) {
            return tokio::select! {
                _ = tokio::signal::ctrl_c() => "ctrl-c",
                _ = term.recv() => "sigterm",
                _ = hup.recv() => "sighup",
            };
        }
    }
    #[cfg(windows)]
    {
        if let Ok(mut ctrl_break) = tokio::signal::windows::ctrl_break() {
            return tokio::select! {
                _ = tokio::signal::ctrl_c() => "ctrl-c",
                _ = ctrl_break.recv() => "ctrl-break",
            };
        }
    }
    let _ = tokio::signal::ctrl_c().await;
    "ctrl-c"
}

/// Returns once `file` exists, looking ten times a second.
async fn file_appears(file: &std::path::Path) {
    while !file.exists() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::main]
async fn main() {
    let args = match parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{}", caltrop_core::provenance::sentence(&e));
            std::process::exit(2);
        }
    };
    let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
    println!("Generating a fresh PKI for {} (five landmark families, SQIsign key generation included)...", args.name);
    let pki = TestPki::generate(&args.name, args.batch, &mut rng);
    let baseline = match args.baseline_listen {
        Some(_) => match caltrop_quic::baseline::BaselinePki::generate(&args.name) {
            Ok(b) => Some(b),
            Err(e) => {
                eprintln!("Could not create the TLS baseline certificates: {e}");
                std::process::exit(1);
            }
        },
        None => None,
    };
    let bundle_text = bundle::write(
        &pki.server_name,
        (&pki.root.name, pki.root.key.alg, &pki.root.key.public),
        &pki.mtc_authority.public_keys(),
        &pki.landmark,
        baseline.as_ref().map(|b| b.root.as_ref()),
    );
    if let Err(e) = std::fs::write(&args.bundle_out, &bundle_text) {
        eprintln!("Could not write {}: {e}", args.bundle_out.display());
        std::process::exit(1);
    }
    let fp = bundle::read(&bundle_text)
        .map(|b| b.fingerprint)
        .unwrap_or_default();
    println!("Trust bundle: {}", args.bundle_out.display());
    println!("Fingerprint:  {}", bundle::short_fingerprint(&fp));
    println!("Check this fingerprint on the client before trusting any result.");

    let (core, _, _) = pki.into_server_config(&args.tiers);
    let signer = caltrop_quic::batch_signer(args.batch_signers);
    let core = core.with_signer(signer.clone());
    let server = match caltrop_quic::endpoint(
        args.listen,
        Some(caltrop_quic::tuned_server_config(core, args.tuning)),
    ) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("Could not listen on {}: {e}", args.listen);
            std::process::exit(1);
        }
    };
    let baseline_server = match (&baseline, args.baseline_listen) {
        (Some(b), Some(at)) => {
            let config = b.server_config(args.tuning).unwrap_or_else(|e| {
                eprintln!("Could not configure the TLS baseline: {e}");
                std::process::exit(1);
            });
            match caltrop_quic::endpoint(at, Some(config)) {
                Ok(e) => Some(e),
                Err(e) => {
                    eprintln!("Could not listen on {at} for the TLS baseline: {e}");
                    std::process::exit(1);
                }
            }
        }
        _ => None,
    };
    let ledger: field::SharedLedger = Arc::new(Mutex::new(Ledger::new()));
    let tiers: Vec<&str> = args.tiers.iter().map(|t| t.label()).collect();
    field::record(
        &ledger,
        "server.start",
        &format!(
            "name={} listen={} tiers={} bundle={} limits={:?} initial_window={} heavy_lane={} batch_signers={}",
            args.name,
            args.listen,
            tiers.join(","),
            fp,
            args.limits,
            args.tuning
                .initial_window
                .unwrap_or(caltrop_quic::DEFAULT_INITIAL_WINDOW),
            caltrop_quic::lane::width(),
            args.batch_signers
        ),
    );
    field::record(
        &ledger,
        "run.provenance",
        &caltrop_core::provenance::Provenance::here().entry(),
    );
    #[cfg(target_os = "linux")]
    tokio::spawn(cpu_sampler(ledger.clone()));
    if let Some(every) = args.seal_every {
        tokio::spawn(rotate_ledger(
            ledger.clone(),
            every,
            args.ledger_dir.clone(),
        ));
    }
    if let (Some(b), Some(at)) = (&baseline, args.baseline_listen) {
        field::record(
            &ledger,
            "baseline.start",
            &format!(
                "listen={at} groups=X25519MLKEM768,X25519 chain_bytes={} alpn=caltrop-baseline",
                b.chain_bytes()
            ),
        );
        println!(
            "TLS 1.3 baseline (X25519MLKEM768 or X25519, ECDSA P-256 chain of {} bytes) on {at}.",
            b.chain_bytes()
        );
    }
    println!(
        "Listening on {} for {} {}. Ctrl-C to stop and seal the ledger; closing the window loses it.",
        args.listen,
        if tiers.len() == 1 { "Tier" } else { "Tiers" },
        tiers.join(", ")
    );
    let serving = tokio::spawn(field::serve(
        server.clone(),
        args.limits.clone(),
        ledger.clone(),
    ));
    let baseline_serving = baseline_server
        .clone()
        .map(|b| tokio::spawn(field::serve(b, args.limits.clone(), ledger.clone())));
    let reason = match &args.stop_file {
        Some(file) => tokio::select! {
            r = stop_requested() => r,
            () = file_appears(file) => "stop-file",
        },
        None => stop_requested().await,
    };
    server.close(0u32.into(), b"shutdown");
    serving.abort();
    if let Some(b) = &baseline_server {
        b.close(0u32.into(), b"shutdown");
    }
    if let Some(t) = baseline_serving {
        t.abort();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    let totals = signer.totals();
    field::record(
        &ledger,
        "batch.totals",
        &format!(
            "signatures={} handshakes={} largest={}",
            totals.signatures, totals.handshakes, totals.largest
        ),
    );
    field::record(&ledger, "server.stop", &format!("reason={reason}"));
    if totals.handshakes > 0 {
        println!(
            "Signed {} with {} (largest batch {}).",
            count(totals.handshakes as usize, "handshake"),
            count(totals.signatures as usize, "signature"),
            totals.largest
        );
    }
    let finished = std::mem::take(&mut *ledger.lock().expect("ledger lock"));
    seal_to_file(&finished, &args.ledger_dir);
}

/// Seals `ledger` with a fresh ML-DSA-87 key and writes it to a new dated
/// file in `dir`, printing where it went and the seal key's fingerprint.
/// Returns the file's name.
fn seal_to_file(ledger: &Ledger, dir: &std::path::Path) -> Option<String> {
    let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
    let seal_key = alg::sig_keygen(SigAlg::MlDsa87, &mut rng);
    let text = match ledger.seal(&seal_key) {
        Ok(seal) => ledger.to_text(Some(&seal)),
        Err(e) => {
            eprintln!("Could not seal the ledger: {e}");
            ledger.to_text(None)
        }
    };
    if let Err(e) = std::fs::create_dir_all(dir) {
        eprintln!("Could not create {}: {e}", dir.display());
    }
    // Two seals can fall in the same second (a rotation and the final one),
    // so a taken name gets a numbered suffix rather than losing the ledger.
    let base = now_ms() / 1000;
    for n in 1..100u32 {
        let name = if n == 1 {
            format!("server-{base}.ledger")
        } else {
            format!("server-{base}-{n}.ledger")
        };
        let path = dir.join(&name);
        match write_new(&path, text.as_bytes()) {
            Ok(()) => {
                println!(
                    "Sealed ledger: {} (seal key {})",
                    path.display(),
                    &to_hex(&caltrop_core::hash::sha3_512(&[&seal_key.public]))[..16]
                );
                return Some(name);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                eprintln!("Could not write {}: {e}", path.display());
                return None;
            }
        }
    }
    eprintln!(
        "Could not find a free name for the ledger in {}",
        dir.display()
    );
    None
}

/// Every `every`, seals the ledger so far into its own file and carries on
/// in a new one, whose first entry holds that file's head hash and a later
/// one its name, so the files of a long campaign form one chain that a crash
/// can cut short by at most one period.
async fn rotate_ledger(ledger: field::SharedLedger, every: Duration, dir: PathBuf) {
    let mut tick = tokio::time::interval(every);
    tick.tick().await;
    loop {
        tick.tick().await;
        let finished = {
            let mut l = ledger.lock().expect("ledger lock");
            let finished = std::mem::take(&mut *l);
            let _ = l.append(
                now_ms(),
                "ledger.continues",
                &format!("previous_head={}", to_hex(&finished.head())),
            );
            let _ = l.append(
                now_ms(),
                "run.provenance",
                &caltrop_core::provenance::Provenance::here().entry(),
            );
            finished
        };
        let name = tokio::task::spawn_blocking({
            let dir = dir.clone();
            move || seal_to_file(&finished, &dir)
        })
        .await
        .ok()
        .flatten();
        if let Some(name) = name {
            field::record(&ledger, "ledger.previous", &format!("file={name}"));
        }
    }
}

/// One minute's CPU time on this machine, split into busy, idle, waiting for
/// disk and stolen by the hypervisor, every minute while the server runs, so
/// that noise from other guests on a shared host shows up in the ledger
/// beside the handshakes it could have slowed.
#[cfg(target_os = "linux")]
async fn cpu_sampler(ledger: field::SharedLedger) {
    // user nice system idle iowait irq softirq steal, in clock ticks.
    fn read() -> Option<[u64; 8]> {
        let text = std::fs::read_to_string("/proc/stat").ok()?;
        let mut parts = text.lines().next()?.split_whitespace();
        if parts.next()? != "cpu" {
            return None;
        }
        let mut v = [0u64; 8];
        for slot in &mut v {
            *slot = parts.next()?.parse().ok()?;
        }
        Some(v)
    }
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    tick.tick().await;
    let mut last = read();
    loop {
        tick.tick().await;
        let now = read();
        if let (Some(a), Some(b)) = (last, now) {
            let d: Vec<u64> = b
                .iter()
                .zip(&a)
                .map(|(x, y)| x.saturating_sub(*y))
                .collect();
            let total: u64 = d.iter().sum();
            if total > 0 {
                let pct = |v: u64| 100.0 * v as f64 / total as f64;
                field::record(
                    &ledger,
                    "server.cpu",
                    &format!(
                        "busy_pct={:.2} idle_pct={:.2} iowait_pct={:.2} steal_pct={:.2}",
                        pct(d[0] + d[1] + d[2] + d[5] + d[6]),
                        pct(d[3]),
                        pct(d[4]),
                        pct(d[7])
                    ),
                );
            }
        }
        last = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_seals_in_the_same_second_both_reach_the_disk() {
        let dir = std::env::temp_dir().join(format!("caltrop-seal-{}", std::process::id()));
        let mut l = Ledger::new();
        l.append(1, "server.start", "test").unwrap();
        let a = seal_to_file(&l, &dir).expect("first seal");
        let b = seal_to_file(&l, &dir).expect("second seal");
        assert_ne!(a, b);
        for name in [a, b] {
            let text = std::fs::read_to_string(dir.join(name)).unwrap();
            assert!(caltrop_core::ledger::verify_text(&text, None).is_ok());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
