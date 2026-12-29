//! Field-test client: measures every requested tier, and the TLS 1.3
//! calibration baseline, against a Caltrop server and writes a CSV plus a
//! sealed, tamper-evident ledger.
//!
//! `--vantage` names the place the client runs in, and every record carries
//! it.
//!
//! With `--profile`, every connection crosses the built-in link emulator
//! first, under one of the study's network profiles. With `--local`,
//! the server runs inside this process on a fresh PKI, so a whole emulated
//! matrix (every profile, every tier, the baselines) is one command with
//! nothing to copy between machines. Emulated runs go to data/emulated, real
//! paths to data/field, and the two are never mixed in one file.
//!
//! Measurements run in rounds rather than one after another: each round
//! visits every profile and tier pair once, in an order shuffled afresh from
//! a seed the ledger records, so a path or machine that changes during a run
//! (a busy hour, a route change, a warm processor) spreads its effect over
//! every pair instead of landing on whichever ran then. Warm-up rounds come
//! first, are written down like the rest and are marked, and the summaries
//! leave them out. Each summary median carries its 95% bootstrap interval,
//! drawn from the same recorded seed, so the interval can be recomputed
//! from the CSV.
//!
//! A long run can be ended early with Ctrl-C: the round in progress
//! finishes, so every pair keeps the same number of rounds, and what was
//! measured is summarised, sealed and written as usual, with the stop
//! recorded in the ledger.

use caltrop_core::ledger::Ledger;
use caltrop_core::params::TierId;
use caltrop_core::stats;
use caltrop_core::testing::TestPki;
use caltrop_core::Severity;
use caltrop_netem::profile::{self as netem_profile, Overrides, Profile};
use caltrop_netem::record::{count, data_dir, now_ms, seal, slug, write_new};
use caltrop_netem::{Clock, Emulator};
use caltrop_quic::baseline::{self, BaselinePki};
use caltrop_quic::field::{self, Limits, Measurement};
use caltrop_quic::{bundle, Arm, CaltropClientConfig};
use std::collections::HashMap;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct Args {
    server: Option<SocketAddr>,
    server_text: String,
    baseline_port: u16,
    name: Option<String>,
    bundle: PathBuf,
    arms: Option<Vec<Arm>>,
    pin: Option<TierId>,
    count: usize,
    bytes: usize,
    vantage: Option<String>,
    out: Option<PathBuf>,
    pause: Duration,
    warmup: usize,
    tuning: caltrop_quic::Tuning,
    profiles: Option<String>,
    overrides: Overrides,
    local: bool,
    keep_port: bool,
    seed: Option<u64>,
}

const HELP: &str = "Usage: caltrop-client [options]

  --server HOST:PORT  server to measure (default 127.0.0.1:4433)
  --bundle FILE       trust bundle written by the server (default trust.bundle)
  --name NAME         server name to ask for (default: the bundle's)
  --tiers LIST        tiers and baselines to measure, comma-separated:
                      0, 0m, 1, 2, 3, 4, tls (TLS 1.3 X25519MLKEM768),
                      tls-classic (TLS 1.3 X25519), tiers, or all
                      (default: the six tiers and tls)
  --baseline-port N   UDP port of the server's TLS baseline (default 4443)
  --pin TIER          refuse any tier weaker than TIER, and leave those out
  --count N           measured connections per tier (default 20)
  --warmup N          marked warm-up rounds before them (default 1)
  --bytes N           response size per connection (default 4096)
  --vantage TEXT      where this client runs (default \"This computer\")
  --out DIR           results directory (default data/field, or data/emulated
                      with --profile)
  --pause-ms N        pause between connections (default 200)
  --initial-window N  initial congestion window in bytes (default 12000, quinn's)
  --seed N            seed for the order and the emulator (default: the start time)
  --keep-port         keep one local port for the whole run, as the study's campaign
                      did (default: take a new one after a connection times out)

Emulated network:
  --profile LIST      cross the link emulator under these profiles, comma-separated:
                      lab, broadband, mobile, transcontinental, lossy, unshaped,
                      all (the study's five), or a profile file from caltrop-netem probe
  --local             run the server inside this process on a fresh PKI, with the
                      TLS baseline, so no server, bundle or second machine is needed
PROFILE_OVERRIDES";

fn help() -> String {
    HELP.replace("PROFILE_OVERRIDES", netem_profile::OVERRIDE_HELP)
}

fn parse() -> Result<Args, String> {
    let mut a = Args {
        server: None,
        server_text: "127.0.0.1:4433".into(),
        baseline_port: 4443,
        name: None,
        bundle: "trust.bundle".into(),
        arms: None,
        pin: None,
        count: 20,
        bytes: 4096,
        vantage: None,
        out: None,
        pause: Duration::from_millis(200),
        warmup: 1,
        tuning: caltrop_quic::Tuning::default(),
        profiles: None,
        overrides: Overrides::default(),
        local: false,
        keep_port: false,
        seed: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        if flag == "--local" {
            a.local = true;
            continue;
        }
        if flag == "--keep-port" {
            a.keep_port = true;
            continue;
        }
        if flag == "--help" || flag == "-h" {
            println!("{}", help());
            std::process::exit(0);
        }
        let value = it.next().ok_or(format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--server" => {
                a.server = Some(
                    value
                        .to_socket_addrs()
                        .map_err(|e| format!("--server {value}: {e}"))?
                        .next()
                        .ok_or(format!("--server {value}: no address"))?,
                );
                a.server_text = value;
            }
            "--baseline-port" => {
                a.baseline_port = value.parse().map_err(|e| format!("--baseline-port: {e}"))?
            }
            "--bundle" => a.bundle = value.into(),
            "--name" => a.name = Some(value),
            "--tiers" => a.arms = Some(Arm::parse_list(&value)?),
            "--pin" => {
                a.pin = Some(TierId::from_label(&value).ok_or(format!("unknown tier {value}"))?)
            }
            "--count" => a.count = value.parse().map_err(|e| format!("--count: {e}"))?,
            "--bytes" => a.bytes = value.parse().map_err(|e| format!("--bytes: {e}"))?,
            "--vantage" => a.vantage = Some(value),
            "--out" => a.out = Some(value.into()),
            "--pause-ms" => {
                a.pause =
                    Duration::from_millis(value.parse().map_err(|e| format!("--pause-ms: {e}"))?)
            }
            "--warmup" => a.warmup = value.parse().map_err(|e| format!("--warmup: {e}"))?,
            "--initial-window" => {
                a.tuning.initial_window = Some(caltrop_quic::parse_initial_window(&value)?)
            }
            "--seed" => a.seed = Some(value.parse().map_err(|e| format!("--seed: {e}"))?),
            "--profile" => a.profiles = Some(value),
            other => {
                if !a.overrides.take(other, &value)? {
                    return Err(format!("unknown option {other}\n\n{}", help()));
                }
            }
        }
    }
    if a.count == 0 || a.count > 10_000 || a.bytes > field::MAX_RESPONSE || a.warmup > 100 {
        return Err(
            "--count must be 1 to 10000, --warmup at most 100 and --bytes at most 4 MiB".into(),
        );
    }
    if !a.overrides.is_empty() && a.profiles.is_none() {
        return Err("--rtt, --loss and the other link options need --profile".into());
    }
    if a.local && a.server.is_some() {
        return Err("--local runs its own server; leave out --server".into());
    }
    Ok(a)
}

/// Raised by the first Ctrl-C; the run stops at the next round boundary. A
/// second Ctrl-C quits at once without saving.
fn stop_on_ctrl_c() -> Arc<AtomicBool> {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            flag.store(true, Ordering::SeqCst);
            eprintln!(
                "\nCtrl-C: finishing this round, then saving. Press Ctrl-C again to quit without saving."
            );
            if tokio::signal::ctrl_c().await.is_ok() {
                std::process::exit(130);
            }
        }
    });
    stop
}

fn csv_field(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("{}", caltrop_core::provenance::sentence(&msg.to_string()));
    std::process::exit(1);
}

/// Where each arm connects and how.
struct Target {
    caltrop: SocketAddr,
    baseline: Option<SocketAddr>,
    name: String,
    trust: Arc<caltrop_core::pki::TrustStore>,
    baseline_root: Option<Vec<u8>>,
    fingerprint: String,
}

/// A server running inside this process for `--local`.
struct LocalServer {
    _caltrop: quinn::Endpoint,
    _baseline: quinn::Endpoint,
    ledger: field::SharedLedger,
    chain_bytes: usize,
}

fn start_local(tuning: caltrop_quic::Tuning) -> (Target, LocalServer) {
    let name = "caltrop.test";
    println!("Generating a fresh PKI for the local server (SQIsign key generation included)...");
    let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
    let pki = TestPki::generate(name, 1024, &mut rng);
    let base = BaselinePki::generate(name).unwrap_or_else(|e| fail(e));
    let (core, trust, _) = pki.into_server_config(&TierId::ALL);
    let core = core.with_signer(caltrop_quic::batch_signer(
        caltrop_quic::default_batch_signers(),
    ));
    let loopback: SocketAddr = "127.0.0.1:0".parse().expect("valid");
    let caltrop = caltrop_quic::endpoint(
        loopback,
        Some(caltrop_quic::tuned_server_config(core, tuning)),
    )
    .unwrap_or_else(|e| fail(format!("could not open the local server: {e}")));
    let tls = caltrop_quic::endpoint(
        loopback,
        Some(base.server_config(tuning).unwrap_or_else(|e| fail(e))),
    )
    .unwrap_or_else(|e| fail(format!("could not open the local baseline: {e}")));
    let ledger: field::SharedLedger = Arc::new(Mutex::new(Ledger::new()));
    // The client is the only caller, so the abuse limits are opened wide.
    let limits = Limits {
        per_address: 1_000_000,
        retry_above: 1_000,
        max_handshakes: 64,
        ..Limits::default()
    };
    tokio::spawn(field::serve(
        caltrop.clone(),
        limits.clone(),
        ledger.clone(),
    ));
    tokio::spawn(field::serve(tls.clone(), limits, ledger.clone()));
    let target = Target {
        caltrop: caltrop.local_addr().expect("bound"),
        baseline: Some(tls.local_addr().expect("bound")),
        name: name.into(),
        trust: Arc::new(trust),
        baseline_root: Some(base.root.to_vec()),
        fingerprint: "local".into(),
    };
    (
        target,
        LocalServer {
            _caltrop: caltrop,
            _baseline: tls,
            ledger,
            chain_bytes: base.chain_bytes(),
        },
    )
}

fn remote(args: &Args) -> Target {
    let text = std::fs::read_to_string(&args.bundle)
        .unwrap_or_else(|e| fail(format!("could not read {}: {e}", args.bundle.display())));
    let b = bundle::read(&text).unwrap_or_else(|e| fail(format!("refusing the trust bundle: {e}")));
    let caltrop = args
        .server
        .unwrap_or_else(|| "127.0.0.1:4433".parse().expect("valid"));
    println!(
        "Trust bundle fingerprint {}",
        bundle::short_fingerprint(&b.fingerprint)
    );
    println!("Compare it with the server console before trusting these numbers.");
    Target {
        caltrop,
        baseline: b
            .baseline_root
            .as_ref()
            .map(|_| SocketAddr::new(caltrop.ip(), args.baseline_port)),
        name: args.name.clone().unwrap_or_else(|| b.server_name.clone()),
        trust: Arc::new(b.trust),
        baseline_root: b.baseline_root,
        fingerprint: b.fingerprint,
    }
}

#[derive(Default, Clone, Copy)]
struct LinkTally {
    datagrams: u64,
    drops: u64,
    late_p99_us: u32,
    late_max_us: u32,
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
    let profiles: Vec<Profile> = match &args.profiles {
        None => Vec::new(),
        Some(list) => {
            let ps = netem_profile::resolve_list(list).unwrap_or_else(|e| fail(e));
            if args.overrides.is_empty() {
                ps
            } else if let [p] = &ps[..] {
                vec![args.overrides.apply(p).unwrap_or_else(|e| fail(e))]
            } else {
                fail("link options like --rtt apply to a single --profile")
            }
        }
    };
    let emulated = !profiles.is_empty();
    let (target, local) = if args.local {
        let (t, l) = start_local(args.tuning);
        (t, Some(l))
    } else {
        (remote(&args), None)
    };
    let explicit = args.arms.is_some();
    let mut arms = args.arms.clone().unwrap_or_else(Arm::standard);
    if target.baseline_root.is_none() && arms.iter().any(|a| matches!(a, Arm::Tls(_))) {
        if explicit {
            fail("this server's trust bundle has no TLS baseline; restart the server without --baseline-listen off, or leave tls out of --tiers");
        }
        println!("This server runs no TLS baseline, so only the Caltrop tiers are measured.");
        arms.retain(|a| matches!(a, Arm::Caltrop(_)));
    }
    if let Some(pin) = args.pin {
        // A pinned client never offers a weaker tier, so there is nothing to
        // measure on one.
        let all = arms.len();
        arms.retain(|a| !matches!(a, Arm::Caltrop(t) if t.strength_rank() < pin.strength_rank()));
        if arms.is_empty() {
            fail(format!(
                "--pin {} refuses every tier in --tiers",
                pin.label()
            ));
        }
        if arms.len() < all {
            println!(
                "Pinned at Tier {}, so weaker tiers are left out.",
                pin.label()
            );
        }
    }
    let vantage = args
        .vantage
        .clone()
        .unwrap_or_else(|| "This computer".into());
    let out_dir = args
        .out
        .clone()
        .unwrap_or_else(|| data_dir(if emulated { "emulated" } else { "field" }));
    let server_text = if args.local {
        "in-process".to_string()
    } else {
        args.server_text.clone()
    };
    println!(
        "Vantage: {vantage}. Server: {server_text} as {}.",
        target.name
    );
    println!("{}.", caltrop_core::provenance::Provenance::here().line());

    let started = now_ms();
    let order_seed = args.seed.unwrap_or(started);
    let clock = Clock::calibrate();
    let emulator = if emulated {
        let emu = Emulator::start_with_clock(
            "127.0.0.1:0".parse().expect("valid"),
            target.caltrop,
            &profiles[0],
            order_seed,
            clock,
        )
        .unwrap_or_else(|e| fail(format!("could not start the link emulator: {e}")));
        for p in &profiles {
            println!("Profile {}", p.summary());
        }
        Some(emu)
    } else {
        None
    };

    let bind: SocketAddr = if target.caltrop.is_ipv6() {
        "[::]:0".parse().expect("valid")
    } else if emulated || args.local {
        "127.0.0.1:0".parse().expect("valid")
    } else {
        "0.0.0.0:0".parse().expect("valid")
    };
    let endpoint = caltrop_quic::endpoint(bind, None)
        .unwrap_or_else(|e| fail(format!("could not open a UDP socket: {e}")));
    let mut ledger = Ledger::new();
    let record = |ledger: &mut Ledger, kind: &str, data: String| {
        let _ = ledger.append(now_ms(), kind, &data);
    };
    let window = args
        .tuning
        .initial_window
        .unwrap_or(caltrop_quic::DEFAULT_INITIAL_WINDOW);
    let profile_keys: Vec<String> = profiles.iter().map(|p| p.key.clone()).collect();
    // An emulated link forwards every flow, so a new port would change nothing.
    let new_port = !args.keep_port && !emulated;
    record(
        &mut ledger,
        "run.start",
        format!(
            "vantage={vantage} server={server_text} name={} tiers={} pin={} count={} warmup={} bytes={} pause_ms={} initial_window={window} order_seed={order_seed} resamples={} port_after_timeout={} bundle={} client={} heavy_lane={} local={} profiles={} timers=precise",
            target.name,
            arms.iter().map(|a| a.label()).collect::<Vec<_>>().join(","),
            args.pin.map(|p| p.label()).unwrap_or("none"),
            args.count,
            args.warmup,
            args.bytes,
            args.pause.as_millis(),
            stats::RESAMPLES,
            if new_port { "new" } else { "same" },
            target.fingerprint,
            env!("CARGO_PKG_VERSION"),
            caltrop_quic::lane::width(),
            args.local,
            if emulated { profile_keys.join(",") } else { "none".into() },
        ),
    );
    record(
        &mut ledger,
        "run.provenance",
        caltrop_core::provenance::Provenance::here().entry(),
    );
    if let Some(l) = &local {
        record(
            &mut ledger,
            "baseline.start",
            format!(
                "groups=X25519MLKEM768,X25519 chain_bytes={} alpn=caltrop-baseline",
                l.chain_bytes
            ),
        );
    }
    if emulated {
        record(
            &mut ledger,
            "netem.clock",
            format!(
                "overshoot_us={:.0} spin_us={:.0} seed={order_seed}",
                clock.overshoot().as_secs_f64() * 1e6,
                clock.spin_window().as_secs_f64() * 1e6
            ),
        );
        for p in &profiles {
            record(
                &mut ledger,
                "netem.profile",
                format!("{} name={}", p.describe(), p.name),
            );
        }
    }

    let mut csv = String::from(
        "run_unix_ms,vantage,server,offered,index,tier,ok,connect_ms,first_byte_ms,total_ms,rtt_ms,tx_bytes,rx_bytes,tx_datagrams,rx_datagrams,key_confirmed,severity,error,warmup,initial_window,profile,emu_drops\n",
    );
    let configs: Vec<(Arm, quinn::ClientConfig)> = arms
        .iter()
        .map(|arm| {
            let cfg = match arm {
                Arm::Caltrop(t) => caltrop_quic::tuned_client_config(
                    CaltropClientConfig {
                        offered: vec![*t],
                        pin: args.pin,
                        trust: target.trust.clone(),
                    },
                    args.tuning,
                ),
                Arm::Tls(g) => baseline::client_config(
                    target.baseline_root.as_deref().expect("checked above"),
                    *g,
                    args.tuning,
                )
                .unwrap_or_else(|e| fail(e)),
            };
            (*arm, cfg)
        })
        .collect();
    // One cell per profile and arm; without --profile, the profile is "".
    let profile_slots: Vec<Option<usize>> = if emulated {
        (0..profiles.len()).map(Some).collect()
    } else {
        vec![None]
    };
    let cells: Vec<(Option<usize>, Arm)> = profile_slots
        .iter()
        .flat_map(|p| arms.iter().map(move |a| (*p, *a)))
        .collect();
    let mut results: HashMap<(Option<usize>, Arm), Vec<Measurement>> = HashMap::new();
    let mut tallies: HashMap<usize, LinkTally> = HashMap::new();
    let rounds = args.warmup + args.count;
    let stop = stop_on_ctrl_c();
    let mut stopped_at = None;
    println!(
        "{} of {} each{}, seed {order_seed}.",
        count(rounds, "round"),
        count(cells.len(), "connection"),
        if profiles.len() > 1 {
            format!(
                " ({} profiles x {})",
                profiles.len(),
                count(arms.len(), "arm")
            )
        } else {
            String::new()
        }
    );
    for (round, order) in stats::schedule(&cells, rounds, order_seed)
        .into_iter()
        .enumerate()
    {
        if stop.load(Ordering::SeqCst) {
            stopped_at = Some(round);
            break;
        }
        let warm = round < args.warmup;
        for (slot, arm) in order {
            let cfg = configs
                .iter()
                .find(|(x, _)| *x == arm)
                .map(|(_, c)| c.clone())
                .expect("a config for every arm");
            let server_addr = match arm {
                Arm::Caltrop(_) => target.caltrop,
                Arm::Tls(_) => target.baseline.expect("checked above"),
            };
            let dial = match (&emulator, slot) {
                (Some(emu), Some(i)) => {
                    emu.wait_idle(Duration::from_secs(2));
                    if emu.upstream() != server_addr {
                        emu.set_upstream(server_addr);
                    }
                    if emu.profile() != profiles[i] {
                        emu.set_profile(&profiles[i]).unwrap_or_else(|e| fail(e));
                    }
                    emu.reset_report();
                    emu.local_addr()
                }
                _ => server_addr,
            };
            let m = field::measure_once(&endpoint, cfg, dial, &target.name, args.bytes).await;
            let emu_drops = match (&emulator, slot) {
                (Some(emu), Some(i)) => {
                    emu.wait_idle(Duration::from_secs(2));
                    let r = emu.report();
                    let t = tallies.entry(i).or_default();
                    t.datagrams += r.up.counts.datagrams + r.down.counts.datagrams;
                    t.drops += r.drops();
                    t.late_p99_us = t.late_p99_us.max(r.up.late_p99_us.max(r.down.late_p99_us));
                    t.late_max_us = t.late_max_us.max(r.up.late_max_us.max(r.down.late_max_us));
                    r.drops().to_string()
                }
                _ => String::new(),
            };
            let profile_key = slot.map(|i| profiles[i].key.as_str()).unwrap_or("");
            let negotiated = match arm {
                Arm::Tls(g) if m.ok => g.label(),
                _ => m.tier.map(|x| x.label()).unwrap_or(""),
            };
            let sev = m.severity.map(|s| s.label()).unwrap_or("");
            csv.push_str(&format!(
                "{started},{},{},{},{round},{negotiated},{},{:.3},{:.3},{:.3},{:.3},{},{},{},{},{},{sev},{},{warm},{window},{profile_key},{emu_drops}\n",
                csv_field(&vantage),
                csv_field(&server_text),
                arm.label(),
                m.ok,
                m.connect_ms,
                m.first_byte_ms,
                m.total_ms,
                m.rtt_ms,
                m.tx_bytes,
                m.rx_bytes,
                m.tx_datagrams,
                m.rx_datagrams,
                m.key_confirmed,
                csv_field(m.error.as_deref().unwrap_or("")),
            ));
            if m.ok {
                record(
                    &mut ledger,
                    "bench.handshake",
                    format!(
                        "offered={} tier={negotiated} profile={} round={round} warmup={warm} connect_ms={:.3} first_byte_ms={:.3} rtt_ms={:.3} tx={} rx={}",
                        arm.label(),
                        if profile_key.is_empty() { "none" } else { profile_key },
                        m.connect_ms,
                        m.first_byte_ms,
                        m.rtt_ms,
                        m.tx_bytes,
                        m.rx_bytes
                    ),
                );
            } else {
                let kind = match m.severity {
                    Some(Severity::Critical) => "alarm.critical",
                    Some(Severity::Warning) => "alarm.warning",
                    _ => "bench.failure",
                };
                record(
                    &mut ledger,
                    kind,
                    format!(
                        "offered={} profile={} round={round} warmup={warm} error={}",
                        arm.label(),
                        if profile_key.is_empty() {
                            "none"
                        } else {
                            profile_key
                        },
                        m.error.as_deref().unwrap_or("")
                    ),
                );
                if m.severity == Some(Severity::Critical) {
                    eprintln!(
                        "CRITICAL ({}): {}",
                        arm.name(),
                        m.error.as_deref().unwrap_or("")
                    );
                }
            }
            // A flow that the path has stopped forwarding would cost every
            // connection left in the run, so the next one starts a new flow.
            if m.timed_out && new_port {
                let n = round + 1;
                let port = match caltrop_quic::change_port(&endpoint) {
                    Ok(addr) => {
                        println!(
                            "  A connection timed out in round {n}, so the next ones leave from port {}.",
                            addr.port()
                        );
                        addr.port().to_string()
                    }
                    Err(e) => {
                        eprintln!("  A connection timed out in round {n}, and no new port could be opened: {e}");
                        format!("unchanged error={e}")
                    }
                };
                record(
                    &mut ledger,
                    "run.port",
                    format!("reason=timeout round={round} port={port}"),
                );
            }
            if !warm {
                results.entry((slot, arm)).or_default().push(m);
            }
            tokio::time::sleep(args.pause).await;
        }
        if (round + 1) % 5 == 0 && round + 1 < rounds {
            println!("  Round {} of {rounds} done", round + 1);
        }
    }
    endpoint.close(0u32.into(), b"done");
    if let Some(round) = stopped_at {
        println!(
            "\nStopped by Ctrl-C after {round} of {}; saving what was measured.",
            count(rounds, "round")
        );
        record(
            &mut ledger,
            "run.stopped",
            format!("reason=ctrl-c completed_rounds={round} planned_rounds={rounds}"),
        );
    }
    for (i, t) in &tallies {
        record(
            &mut ledger,
            "netem.stats",
            format!(
                "profile={} datagrams={} drops={} late_p99_us={} late_max_us={}",
                profiles[*i].key, t.datagrams, t.drops, t.late_p99_us, t.late_max_us
            ),
        );
    }
    if let Some(l) = &local {
        let accepted = l
            .ledger
            .lock()
            .map(|x| {
                x.entries()
                    .iter()
                    .filter(|e| e.kind == "conn.accepted")
                    .count()
            })
            .unwrap_or(0);
        record(&mut ledger, "local.server", format!("accepted={accepted}"));
    }

    println!(
        "\nIntervals are 95% percentile bootstraps of the median, {} resamples each, drawn from order seed {order_seed}.",
        stats::RESAMPLES
    );
    println!("\n| Profile | Tier | OK | Median connect ms | 95% interval | Median first byte ms | 95% interval | Median RTT ms | Mean client bytes | Mean datagrams sent |");
    println!("|---|---|---|---|---|---|---|---|---|---|");
    for (slot, arm) in &cells {
        let Some(ms) = results.get(&(*slot, *arm)) else {
            continue;
        };
        let profile_name = slot
            .map(|i| profiles[i].name.as_str())
            .unwrap_or(if args.local { "Loopback" } else { "Real path" });
        let profile_key = slot.map(|i| profiles[i].key.as_str()).unwrap_or("");
        let ok: Vec<&Measurement> = ms.iter().filter(|m| m.ok).collect();
        let c: Vec<f64> = ok.iter().map(|m| m.connect_ms).collect();
        let f: Vec<f64> = ok.iter().map(|m| m.first_byte_ms).collect();
        let r: Vec<f64> = ok.iter().map(|m| m.rtt_ms).collect();
        let n = ok.len() as f64;
        let tx: f64 = ok.iter().map(|m| m.tx_bytes as f64).sum::<f64>() / n;
        let dg: f64 = ok.iter().map(|m| m.tx_datagrams as f64).sum::<f64>() / n;
        let interval = |values: &[f64], measure: &str| {
            // The series name fixes the draws. A run over a real path has no
            // profile to put in it.
            let series = if profile_key.is_empty() {
                format!("Tier {} {measure}", arm.label())
            } else {
                format!("{profile_key} {} {measure}", arm.label())
            };
            stats::median_interval(
                values,
                stats::RESAMPLES,
                &mut stats::interval_rng(order_seed, &series),
            )
            .map_or_else(
                || "none".to_string(),
                |(lo, hi)| format!("{lo:.2} to {hi:.2}"),
            )
        };
        let (ci_c, ci_f) = (interval(&c, "connect"), interval(&f, "first byte"));
        let figures = match (stats::median(&c), stats::median(&f), stats::median(&r)) {
            (Some(c), Some(f), Some(r)) => {
                format!("{c:.2} | {ci_c} | {f:.2} | {ci_f} | {r:.2} | {tx:.0} | {dg:.1}")
            }
            _ => ["none"; 7].join(" | "),
        };
        let line = format!(
            "| {profile_name} | {} | {}/{} | {figures} |",
            arm.name(),
            ok.len(),
            ms.len()
        );
        println!("{line}");
        record(&mut ledger, "run.summary", line);
    }
    record(
        &mut ledger,
        "run.end",
        format!("duration_ms={}", now_ms() - started),
    );

    let (ledger_text, seal_key) = seal(&ledger).unwrap_or_else(|e| fail(e));
    if let Err(e) = std::fs::create_dir_all(&out_dir) {
        fail(format!("could not create {}: {e}", out_dir.display()));
    }
    let base = format!("{}-{}", started / 1000, slug(&vantage));
    let csv_path = out_dir.join(format!("{base}.csv"));
    let ledger_path = out_dir.join(format!("{base}.ledger"));
    for (p, body) in [(&csv_path, &csv), (&ledger_path, &ledger_text)] {
        if let Err(e) = write_new(p, body.as_bytes()) {
            fail(format!("could not write {}: {e}", p.display()));
        }
    }
    println!("\nResults: {}", csv_path.display());
    println!(
        "Sealed ledger: {} (seal key {seal_key})",
        ledger_path.display()
    );
    drop(emulator);
}
