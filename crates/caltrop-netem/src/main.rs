//! caltrop-netem: list the study's network profiles, relay UDP through one of
//! them, check the emulator against its own settings, or measure a real
//! path into a profile.

use caltrop_core::ledger::Ledger;
use caltrop_netem::check::{self, Outcome, Plan};
use caltrop_netem::probe::{self, ProbePlan};
use caltrop_netem::profile::{self, rate_text, Overrides, Profile, STUDY_PROFILES};
use caltrop_netem::record::{data_dir, digest, now_ms, seal, slug, stamps, write_new};
use caltrop_netem::{Clock, Emulator};
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const HELP: &str = "Usage: caltrop-netem COMMAND [options]

Commands:
  profiles     list the study's network profiles
  relay        relay UDP from --listen to --forward through a profile
  check        measure the emulator against its own settings and seal the result
  echo         answer a probe; run this on the far host (the field-test server)
  probe        measure the path to an echo and write it as a profile file

relay options:
  --listen ADDR       where clients send (default 127.0.0.1:5533)
  --forward ADDR      the real server (default 127.0.0.1:4433)
  --profile P         a profile name or profile file (default mobile)
  --seed N            seed for loss and jitter draws (default: the start time)
PROFILE_OVERRIDES

check options:
  --profile LIST      profiles to check, comma-separated (default all plus unshaped)
  --quick             fewer probes, for a fast look
  --out DIR           where results go (default data/netem)
  --no-write          print only

echo options:
  --listen ADDR       address to answer on (default 0.0.0.0:4434)

probe options:
  --server HOST:PORT  the echo (port 4434 unless given)
  --name TEXT         the profile's name (default \"Measured line\")
  --seconds N         length of the ping phase (default 60)
  --out DIR           where the profile and raw samples go (default data/profiles)";

fn help() -> String {
    HELP.replace("PROFILE_OVERRIDES", profile::OVERRIDE_HELP)
}

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("{}", caltrop_core::provenance::sentence(&msg.to_string()));
    std::process::exit(2);
}

fn addr(text: &str, default_port: u16) -> SocketAddr {
    let with_port = if text.contains(':') && !text.ends_with(']') {
        text.to_string()
    } else {
        format!("{text}:{default_port}")
    };
    with_port
        .to_socket_addrs()
        .ok()
        .and_then(|mut a| a.next())
        .unwrap_or_else(|| fail(format!("cannot resolve {text}")))
}

fn wait_for_ctrl_c() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| fail(format!("could not start a runtime: {e}")));
    rt.block_on(async {
        let _ = tokio::signal::ctrl_c().await;
    });
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        println!("{}", help());
        return;
    };
    let rest = &args[1..];
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{}", help());
        return;
    }
    match cmd {
        "profiles" => profiles(),
        "relay" => relay(rest),
        "check" => run_check(rest),
        "echo" => echo(rest),
        "probe" => run_probe(rest),
        "help" => println!("{}", help()),
        other => fail(format!("unknown command {other:?}\n\n{}", help())),
    }
}

fn pairs(rest: &[String]) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let flag = rest[i].clone();
        let takes = !matches!(flag.as_str(), "--quick" | "--no-write");
        let value = if takes {
            rest.get(i + 1).cloned()
        } else {
            None
        };
        if takes && value.is_none() {
            fail(format!("{flag} needs a value"));
        }
        out.push((flag, value));
        i += if takes { 2 } else { 1 };
    }
    out
}

fn profiles() {
    println!("| Key | Profile | Round trip | Loss per direction | Bandwidth | Queue | MTU |");
    println!("|---|---|---|---|---|---|---|");
    for k in STUDY_PROFILES.iter().chain(["unshaped"].iter()) {
        let p = Profile::named(k).expect("named profile");
        let rtt = p.rtt.as_secs_f64() * 1000.0;
        let jitter = p.jitter.as_secs_f64() * 1000.0;
        println!(
            "| {} | {} | {} ms{} | {} | {} | {} B | {} B |",
            p.key,
            p.name,
            rtt,
            if jitter > 0.0 {
                format!(" ± {jitter} ms")
            } else {
                String::new()
            },
            p.loss.describe(),
            rate_text(p.down_bps, p.up_bps),
            p.queue_bytes,
            p.mtu
        );
    }
    println!("\nA sixth profile can be your own line: run `caltrop-netem probe` against `caltrop-netem echo` on the field-test server, then pass the file it writes to --profile.");
}

fn relay(rest: &[String]) {
    let mut listen = "127.0.0.1:5533".to_string();
    let mut forward = "127.0.0.1:4433".to_string();
    let mut base = "mobile".to_string();
    let mut seed = now_ms();
    let mut o = Overrides::default();
    for (flag, value) in pairs(rest) {
        let v = value.unwrap_or_default();
        match flag.as_str() {
            "--listen" => listen = v,
            "--forward" => forward = v,
            "--profile" => base = v,
            "--seed" => seed = v.parse().unwrap_or_else(|_| fail("--seed needs a number")),
            f => {
                if !o.take(f, &v).unwrap_or_else(|e| fail(e)) {
                    fail(format!("unknown option {f}"));
                }
            }
        }
    }
    let p = profile::resolve(&base)
        .and_then(|p| o.apply(&p))
        .unwrap_or_else(|e| fail(e));
    let listen = addr(&listen, 5533);
    let forward = addr(&forward, 4433);
    let clock = Clock::calibrate();
    let emu = Emulator::start_with_clock(listen, forward, &p, seed, clock)
        .unwrap_or_else(|e| fail(format!("could not listen on {listen}: {e}")));
    println!("{}", p.summary());
    println!(
        "Relaying {} -> {forward}. Point the client at {} instead of the server.",
        emu.local_addr(),
        emu.local_addr()
    );
    println!(
        "Seed {seed}. Timer: sleep overshoots by {:.0} us at the 97th percentile, so the last {:.0} us of each wait spin{}.",
        clock.overshoot().as_secs_f64() * 1e6,
        clock.spin_window().as_secs_f64() * 1e6,
        if clock.is_coarse() {
            " (this system's sleep is coarse; expect one busy core)"
        } else {
            ""
        }
    );
    println!("Ctrl-C stops the relay and prints what it did.");
    let stop = Arc::new(AtomicBool::new(false));
    let ticker = {
        let stop = stop.clone();
        let emu_report = Arc::new(emu);
        let e = emu_report.clone();
        let t = std::thread::spawn(move || {
            let mut last = 0u64;
            let mut tick = 0u32;
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(250));
                tick += 1;
                let r = e.report();
                let total = r.up.counts.datagrams + r.down.counts.datagrams;
                if total != last && tick.is_multiple_of(40) {
                    println!(
                        "  Up {} in, {} out | down {} in, {} out | dropped {} | lateness p99 {} us",
                        r.up.counts.datagrams,
                        r.up.counts.delivered,
                        r.down.counts.datagrams,
                        r.down.counts.delivered,
                        r.drops(),
                        r.up.late_p99_us.max(r.down.late_p99_us)
                    );
                    last = total;
                }
            }
        });
        (t, emu_report)
    };
    wait_for_ctrl_c();
    stop.store(true, Ordering::Relaxed);
    let (thread, emu) = ticker;
    let _ = thread.join();
    let r = emu.report();
    println!("\nFinal: {}", r.describe());
}

fn run_check(rest: &[String]) {
    let mut list = "all,unshaped".to_string();
    let mut plan = Plan::default();
    let mut out = data_dir("netem");
    let mut write = true;
    for (flag, value) in pairs(rest) {
        let v = value.unwrap_or_default();
        match flag.as_str() {
            "--profile" => list = v,
            "--quick" => {
                plan = Plan {
                    sparse_pings: 100,
                    dense_pings: 1500,
                    dense_gap: Duration::from_millis(1),
                    bursts: 2,
                }
            }
            "--out" => out = PathBuf::from(v),
            "--no-write" => write = false,
            f => fail(format!("unknown option {f}")),
        }
    }
    let profiles = profile::resolve_list(&list).unwrap_or_else(|e| fail(e));
    let started = now_ms();
    let (file_stamp, human) = stamps(started);
    let clock = Clock::calibrate();
    let seed = started;
    let mut ledger = Ledger::new();
    let _ = ledger.append(
        now_ms(),
        "netem.start",
        &format!(
            "seed={seed} profiles={} sparse_pings={} dense_pings={} dense_gap_us={} bursts={} overshoot_us={:.0} spin_us={:.0} os={} cores={} version={}",
            profiles.iter().map(|p| p.key.as_str()).collect::<Vec<_>>().join(","),
            plan.sparse_pings,
            plan.dense_pings,
            plan.dense_gap.as_micros(),
            plan.bursts,
            clock.overshoot().as_secs_f64() * 1e6,
            clock.spin_window().as_secs_f64() * 1e6,
            std::env::consts::OS,
            std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
            env!("CARGO_PKG_VERSION"),
        ),
    );
    let who = caltrop_core::provenance::Provenance::here();
    let _ = ledger.append(now_ms(), "run.provenance", &who.entry());
    println!("Checking the emulator on this machine, {human}. Seed {seed}.");
    println!("{}.", who.line());
    println!(
        "Timer: sleep overshoots by {:.0} us at the 97th percentile; each wait spins its last {:.0} us.\n",
        clock.overshoot().as_secs_f64() * 1e6,
        clock.spin_window().as_secs_f64() * 1e6
    );
    println!("| Profile | Round trip set / measured | Spread set / measured | Loss set / measured | Down set / measured | Up set / measured | MTU | Release p99 | Result |");
    println!("|---|---|---|---|---|---|---|---|---|");
    let mut csv = format!("{}\n", Outcome::CSV_HEADER);
    let mut failed = Vec::new();
    for (i, p) in profiles.iter().enumerate() {
        let o = check::check(p, plan, seed.wrapping_add(i as u64), clock)
            .unwrap_or_else(|e| fail(format!("check of {} failed to run: {e}", p.key)));
        let mbit = |set: u64, got: Option<f64>| {
            if set == 0 {
                "no cap".to_string()
            } else {
                format!(
                    "{} / {}",
                    set as f64 / 1e6,
                    got.map(|g| format!("{g:.2}"))
                        .unwrap_or_else(|| "none".into())
                )
            }
        };
        let (s_set, s_got) = o.spread();
        println!(
            "| {} | {:.1} / {:.2} ms | {:.1} / {:.1} ms | {:.2}% / {:.2}% | {} | {} | {} | {} us | {} |",
            p.name,
            p.rtt.as_secs_f64() * 1000.0,
            o.rtt_median_ms,
            s_set,
            s_got,
            p.loss.rate() * 100.0,
            o.loss_measured * 100.0,
            mbit(p.down_bps, o.down_mbit),
            mbit(p.up_bps, o.up_mbit),
            match o.mtu_enforced {
                Some(true) => "enforced",
                Some(false) => "wrong",
                None => "n/a",
            },
            o.report.up.late_p99_us.max(o.report.down.late_p99_us),
            if o.passed() { "pass" } else { "OFF" }
        );
        if !o.passed() {
            failed.push(format!("{} ({})", p.key, o.misses().join(", ")));
        }
        csv.push_str(&o.csv_row());
        csv.push('\n');
        let _ = ledger.append(now_ms(), "netem.check", &check::describe(&o));
    }
    if failed.is_empty() {
        println!("\nEvery profile behaved as configured.");
    } else {
        println!(
            "\nOff: {}. On a busy machine, or one with only a few cores, the relay can release datagrams late. Close other programs and run the check again before measuring; if a fast profile stays off, report the rate this machine reached alongside your results.",
            failed.join(", ")
        );
    }
    if !write {
        return;
    }
    let stem = format!("check-{file_stamp}");
    let csv_name = format!("{stem}.csv");
    let _ = ledger.append(
        now_ms(),
        "netem.results",
        &format!(
            "file={csv_name} rows={} sha3-512={}",
            profiles.len(),
            digest(csv.as_bytes())
        ),
    );
    let _ = ledger.append(
        now_ms(),
        "netem.end",
        &format!("passed={} off={}", failed.is_empty(), failed.join(",")),
    );
    let (text, key) = seal(&ledger).unwrap_or_else(|e| fail(e));
    std::fs::create_dir_all(&out).unwrap_or_else(|e| fail(format!("{}: {e}", out.display())));
    for (name, body) in [
        (csv_name, csv.as_bytes()),
        (format!("{stem}.ledger"), text.as_bytes()),
    ] {
        write_new(&out.join(&name), body)
            .unwrap_or_else(|e| fail(format!("could not write {name}: {e}")));
    }
    println!(
        "\nResults: {}\nSealed ledger: {} (seal key {key})",
        out.join(format!("{stem}.csv")).display(),
        out.join(format!("{stem}.ledger")).display()
    );
    if !failed.is_empty() {
        std::process::exit(3);
    }
}

fn echo(rest: &[String]) {
    let mut listen = "0.0.0.0:4434".to_string();
    for (flag, value) in pairs(rest) {
        match flag.as_str() {
            "--listen" => listen = value.unwrap_or_default(),
            f => fail(format!("unknown option {f}")),
        }
    }
    let at = addr(&listen, 4434);
    let socket = caltrop_netem::relay::bind_udp(at)
        .unwrap_or_else(|e| fail(format!("could not listen on {at}: {e}")));
    println!("Echo answering probes on {at} (UDP). Open this port in the server's firewall. Ctrl-C to stop.");
    let stop = Arc::new(AtomicBool::new(false));
    let st = stop.clone();
    let worker = std::thread::spawn(move || probe::echo(socket, st));
    wait_for_ctrl_c();
    stop.store(true, Ordering::Relaxed);
    let _ = worker.join();
    println!("Echo stopped.");
}

fn run_probe(rest: &[String]) {
    let mut server = None;
    let mut name = "Measured line".to_string();
    let mut plan = ProbePlan::default();
    let mut out = data_dir("profiles");
    for (flag, value) in pairs(rest) {
        let v = value.unwrap_or_default();
        match flag.as_str() {
            "--server" => server = Some(v),
            "--name" => name = v,
            "--seconds" => {
                plan.seconds = v
                    .parse()
                    .ok()
                    .filter(|s| (10..=3600).contains(s))
                    .unwrap_or_else(|| fail("--seconds is 10 to 3600"))
            }
            "--out" => out = PathBuf::from(v),
            f => fail(format!("unknown option {f}")),
        }
    }
    let server_text = server.unwrap_or_else(|| {
        fail("--server HOST:PORT is required (the host running caltrop-netem echo)")
    });
    let target = addr(&server_text, 4434);
    let key = {
        let s = slug(name.trim_end_matches(" measured"));
        if s == "run" {
            "measured".to_string()
        } else {
            s
        }
    };
    let started = now_ms();
    let (file_stamp, human) = stamps(started);
    println!("Measuring the path to {server_text} ({target}), {human}.");
    println!("{}.", caltrop_core::provenance::Provenance::here().line());
    let p = probe::probe(target, plan, &|line| println!("{line}"))
        .unwrap_or_else(|e| fail(format!("probe failed: {e}")));
    let prof = probe::to_profile(&p, &key, &name).unwrap_or_else(|e| fail(e));
    let (up, down) = probe::directional_loss(&p);
    let mut rtts: Vec<f64> = p.rtts.iter().map(|(_, r)| *r).collect();
    rtts.sort_by(f64::total_cmp);
    let q = |f: f64| rtts[((rtts.len() - 1) as f64 * f).round() as usize];
    println!("\nRound trip: median {:.1} ms, minimum {:.1} ms, 5th to 95th percentile {:.1} to {:.1} ms.", q(0.5), rtts[0], q(0.05), q(0.95));
    println!(
        "Loss: {:.2}% up, {:.2}% down, mean run of {:.2} lost pings.",
        up * 100.0,
        down * 100.0,
        probe::mean_loss_run(&p)
    );
    println!(
        "Capacity from {} down trains and {} up trains: {}.",
        p.down_rates_mbit.len(),
        p.up_rates_mbit.len(),
        rate_text(prof.down_bps, prof.up_bps)
    );
    println!("\n{}", prof.summary());

    let stem = format!("{key}-{file_stamp}");
    let mut profile_text = format!(
        "# Measured by caltrop-netem probe {} against {server_text} at {human}.\n# Pings: {} sent, {} reached the server, {} came back. Trains: {} down, {} up.\n",
        env!("CARGO_PKG_VERSION"),
        p.pings_sent,
        p.pings_at_server,
        p.rtts.len(),
        p.down_rates_mbit.len(),
        p.up_rates_mbit.len()
    );
    profile_text.push_str(&prof.to_text());
    let mut pings = String::from("seq,rtt_ms\n");
    let mut back = p.rtts.iter().peekable();
    for seq in 0..p.pings_sent {
        match back.peek() {
            Some((s, r)) if *s == seq => {
                pings.push_str(&format!("{seq},{r:.3}\n"));
                back.next();
            }
            _ => pings.push_str(&format!("{seq},\n")),
        }
    }
    let mut trains = String::from("direction,mbit_per_s\n");
    for r in &p.down_rates_mbit {
        trains.push_str(&format!("down,{r:.3}\n"));
    }
    for r in &p.up_rates_mbit {
        trains.push_str(&format!("up,{r:.3}\n"));
    }
    let mut ledger = Ledger::new();
    let _ = ledger.append(
        started,
        "probe.start",
        &format!(
            "server={server_text} resolved={target} seconds={} ping_hz={} ping_size={} trains={} train_len={} version={}",
            plan.seconds,
            plan.ping_hz,
            plan.ping_size,
            plan.trains,
            plan.train_len,
            env!("CARGO_PKG_VERSION")
        ),
    );
    let who = caltrop_core::provenance::Provenance::here();
    let _ = ledger.append(started, "run.provenance", &who.entry());
    let files = [
        (format!("{stem}.profile"), profile_text),
        (format!("{stem}-pings.csv"), pings),
        (format!("{stem}-trains.csv"), trains),
    ];
    for (n, body) in &files {
        let _ = ledger.append(
            now_ms(),
            "probe.file",
            &format!("file={n} sha3-512={}", digest(body.as_bytes())),
        );
    }
    let _ = ledger.append(now_ms(), "probe.profile", &prof.describe());
    let (text, seal_key) = seal(&ledger).unwrap_or_else(|e| fail(e));
    std::fs::create_dir_all(&out).unwrap_or_else(|e| fail(format!("{}: {e}", out.display())));
    for (n, body) in files
        .iter()
        .chain([(format!("{stem}.ledger"), text)].iter())
    {
        write_new(&out.join(n), body.as_bytes())
            .unwrap_or_else(|e| fail(format!("could not write {n}: {e}")));
    }
    let profile_path = out.join(format!("{stem}.profile"));
    println!(
        "\nProfile: {}\nRaw samples and sealed ledger beside it (seal key {seal_key}).",
        profile_path.display()
    );
    println!("Use it with: --profile {}", profile_path.display());
}
