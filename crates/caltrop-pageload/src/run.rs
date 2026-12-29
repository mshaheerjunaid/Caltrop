//! The page-load experiment: every site, under every profile, with every
//! arm, loaded in an order shuffled afresh each round from a recorded seed.
//!
//! Each load opens a fresh browser context, so the cache, cookies and
//! connections start empty, and a fresh set of origin connections across
//! the emulated link, so every load pays its handshakes. Warm-up rounds run
//! first, are written down and marked, and stay out of every summary. Every
//! median carries a 95% percentile bootstrap interval drawn from the same
//! seed. The per-load CSV, the summary and the screenshots are fixed by
//! SHA3-512 in a ledger sealed with ML-DSA-87, and nothing is overwritten.

use crate::archive::{origin, Archive};
use crate::chrome;
use crate::lab::{steady_script, Browser, Lab, Page, Waits};
use caltrop_core::ledger::Ledger;
use caltrop_core::stats::{self, median};
use caltrop_netem::record::{count, digest, now_ms, seal, slug, stamps, write_new};
use caltrop_netem::{Clock, Profile};
use caltrop_quic::Arm;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// What to measure and where to put it.
#[derive(Clone, Debug)]
pub struct Plan {
    pub archive: PathBuf,
    pub sites: Option<Vec<String>>,
    pub arms: Vec<Arm>,
    pub profiles: Vec<Profile>,
    pub loads: usize,
    pub warmup: usize,
    pub seed: u64,
    pub waits: Waits,
    pub screenshots: bool,
    pub out: PathBuf,
    pub chrome: chrome::Options,
    pub tuning: caltrop_quic::Tuning,
}

/// One load as it goes into the CSV.
#[derive(Clone, Debug)]
struct Row {
    site: usize,
    profile: usize,
    arm: Arm,
    round: usize,
    warmup: bool,
    page: Page,
    report: crate::front::SessionReport,
    emu: caltrop_netem::Report,
}

pub const CSV_HEADER: &str = "run,site,profile,tier,round,warmup,ok,error,ttfb_ms,fcp_ms,lcp_ms,dcl_ms,load_ms,wall_ms,resources,requests,misses,fuzzy,request_errors,origins,handshake_failures,handshake_median_ms,first_handshake_ms,tx_bytes,rx_bytes,tx_datagrams,rx_datagrams,lost_packets,emu_drops,emu_late_p99_us";

pub const SUMMARY_HEADER: &str = "site,profile,tier,n,ok,ttfb_median_ms,ttfb_low95,ttfb_high95,fcp_median_ms,fcp_low95,fcp_high95,lcp_median_ms,lcp_low95,lcp_high95,load_median_ms,load_low95,load_high95,requests_median,origins_median,misses_total";

fn opt(v: Option<f64>) -> String {
    v.map(|x| format!("{x:.1}")).unwrap_or_default()
}

fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

fn handshake_figures(
    r: &crate::front::SessionReport,
    site: &str,
) -> (u64, Option<f64>, Option<f64>) {
    let failures = r.handshakes.iter().filter(|h| !h.ok).count() as u64;
    let ok: Vec<f64> = r.handshakes.iter().filter(|h| h.ok).map(|h| h.ms).collect();
    let first = origin(site).and_then(|o| {
        r.handshakes
            .iter()
            .find(|h| h.origin == o && h.ok)
            .map(|h| h.ms)
    });
    (failures, median(&ok), first)
}

impl Row {
    fn csv(&self, run: &str, sites: &[String], profiles: &[Profile]) -> String {
        let p = &self.page;
        let r = &self.report;
        let (failures, hs_median, first) = handshake_figures(r, &sites[self.site]);
        format!(
            "{run},{},{},{},{},{},{},{},{},{},{},{},{},{:.1},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            quote(&sites[self.site]),
            profiles[self.profile].key,
            self.arm.label(),
            self.round,
            self.warmup,
            p.ok,
            quote(p.error.as_deref().unwrap_or("")),
            opt(p.ttfb),
            opt(p.fcp),
            opt(p.lcp),
            opt(p.dcl),
            opt(p.load),
            p.wall_ms,
            p.resources,
            r.requests,
            r.misses,
            r.fuzzy,
            r.errors,
            r.handshakes.len(),
            failures,
            opt(hs_median),
            opt(first),
            r.tx_bytes,
            r.rx_bytes,
            r.tx_datagrams,
            r.rx_datagrams,
            r.lost_packets,
            self.emu.drops(),
            self.emu.up.late_p99_us.max(self.emu.down.late_p99_us),
        )
    }
}

fn interval(values: &[f64], seed: u64, series: &str) -> (String, String) {
    stats::median_interval(
        values,
        stats::RESAMPLES,
        &mut stats::interval_rng(seed, series),
    )
    .map_or((String::new(), String::new()), |(lo, hi)| {
        (format!("{lo:.1}"), format!("{hi:.1}"))
    })
}

/// Runs the plan. Prints progress and a summary, and writes the results.
pub fn run(plan: Plan) -> Result<(), String> {
    let archive = Arc::new(Archive::read(&plan.archive)?);
    let sites = plan
        .sites
        .clone()
        .unwrap_or_else(|| archive.meta.sites.clone());
    for s in &sites {
        if !archive.meta.sites.contains(s) {
            return Err(format!("{s} is not one of the archive's recorded sites"));
        }
    }
    let started = now_ms();
    let (file_stamp, human) = stamps(started);
    let clock = Clock::calibrate();
    println!("Starting the replay servers, the link emulator and the front end (SQIsign key generation included)...");
    let lab = Lab::start(
        archive.clone(),
        &plan.arms,
        &plan.profiles[0],
        plan.seed,
        clock,
        plan.tuning,
    )?;
    let mut chrome_options = plan.chrome.clone();
    chrome_options.tls_port = lab.front.tls_port;
    chrome_options.http_port = lab.front.http_port;
    chrome_options.spki = lab.front.ca.spki_hash().to_string();
    let mut browser = Browser::start(&chrome_options)?;
    let script = steady_script(archive.meta.seed, archive.meta.clock_ms);
    let mut cells: Vec<(usize, usize, Arm)> = Vec::new();
    for s in 0..sites.len() {
        for p in 0..plan.profiles.len() {
            for a in &plan.arms {
                cells.push((s, p, *a));
            }
        }
    }
    let rounds = plan.warmup + plan.loads;
    let total = rounds * cells.len();
    println!(
        "{human}. {} on {}. {} x {} x {}, {} ({} warm-up): {}. Seed {}.",
        browser.version,
        std::env::consts::OS,
        count(sites.len(), "site"),
        count(plan.profiles.len(), "profile"),
        count(plan.arms.len(), "arm"),
        count(rounds, "round"),
        plan.warmup,
        count(total, "load"),
        plan.seed
    );

    let mut ledger = Ledger::new();
    let rec = |l: &mut Ledger, kind: &str, data: String| {
        let _ = l.append(now_ms(), kind, &data);
    };
    rec(
        &mut ledger,
        "run.start",
        format!(
            "archive={} archive_sha3-512={} sites={} tiers={} profiles={} loads={} warmup={} seed={} resamples={} load_timeout_s={} quiet_ms={} settle_s={} browser={} os={} cores={} heavy_lane={} chain_bytes={} initial_window={} version={}",
            plan.archive.display(),
            archive.digest,
            sites.len(),
            plan.arms.iter().map(|a| a.label()).collect::<Vec<_>>().join(","),
            plan.profiles.iter().map(|p| p.key.as_str()).collect::<Vec<_>>().join(","),
            plan.loads,
            plan.warmup,
            plan.seed,
            stats::RESAMPLES,
            plan.waits.load.as_secs(),
            plan.waits.quiet.as_millis(),
            plan.waits.settle.as_secs(),
            browser.version,
            std::env::consts::OS,
            std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
            caltrop_quic::lane::width(),
            lab.chain_bytes,
            plan.tuning.initial_window.unwrap_or(caltrop_quic::DEFAULT_INITIAL_WINDOW),
            env!("CARGO_PKG_VERSION"),
        ),
    );
    let who = caltrop_core::provenance::Provenance::here();
    rec(&mut ledger, "run.provenance", who.entry());
    println!("{}.", who.line());
    for s in &sites {
        rec(&mut ledger, "run.site", s.clone());
    }
    rec(
        &mut ledger,
        "run.chrome",
        format!(
            "exe={} flags={}",
            chrome_options.exe.display(),
            browser.flags.join(" ")
        ),
    );
    rec(
        &mut ledger,
        "netem.clock",
        format!(
            "overshoot_us={:.0} spin_us={:.0}",
            clock.overshoot().as_secs_f64() * 1e6,
            clock.spin_window().as_secs_f64() * 1e6
        ),
    );
    for p in &plan.profiles {
        rec(
            &mut ledger,
            "netem.profile",
            format!("{} name={}", p.describe(), p.name),
        );
    }

    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = stop.clone();
        lab.rt.spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                stop.store(true, Ordering::SeqCst);
                eprintln!("\nCtrl-C: finishing this round, then saving. Press Ctrl-C again to quit without saving.");
                if tokio::signal::ctrl_c().await.is_ok() {
                    std::process::exit(130);
                }
            }
        });
    }
    let shots_dir = plan.out.join(format!("pageloads-{file_stamp}-shots"));
    let mut shots: Vec<(String, Vec<u8>)> = Vec::new();
    let mut rows: Vec<Row> = Vec::new();
    let mut done = 0usize;
    let mut stopped_at = None;
    let began = Instant::now();
    for (round, order) in stats::schedule(&cells, rounds, plan.seed)
        .into_iter()
        .enumerate()
    {
        if stop.load(Ordering::SeqCst) {
            stopped_at = Some(round);
            break;
        }
        let warm = round < plan.warmup;
        for (site, profile, arm) in order {
            let p = &plan.profiles[profile];
            let want_shot = plan.screenshots
                && !warm
                && !rows
                    .iter()
                    .any(|r| !r.warmup && r.site == site && r.profile == profile && r.arm == arm);
            let page = match lab.begin(arm, p) {
                Err(e) => Page {
                    error: Some(e),
                    ..Page::default()
                },
                Ok(_) => {
                    let front = lab.front.clone();
                    let activity = move || front.activity();
                    match browser.load(&sites[site], &script, plan.waits, want_shot, &activity) {
                        Ok(page) => page,
                        Err(e) => {
                            let _ = browser.restart();
                            Page {
                                error: Some(format!("browser: {e}")),
                                ..Page::default()
                            }
                        }
                    }
                }
            };
            let (report, emu) = lab.end();
            if let Some(jpg) = page.screenshot.clone() {
                shots.push((
                    format!("{}_{}_tier-{}.jpg", slug(&sites[site]), p.key, arm.label()),
                    jpg,
                ));
            }
            done += 1;
            let line = format!(
                "[{done}/{total}] {} | {} | {}: {}",
                sites[site],
                p.name,
                arm.name(),
                if page.ok {
                    format!(
                        "load {:.0} ms, LCP {}, {}, {}{}{}",
                        page.load.unwrap_or(0.0),
                        page.lcp
                            .map(|v| format!("{v:.0} ms"))
                            .unwrap_or_else(|| "none".into()),
                        count(report.requests as usize, "request"),
                        count(report.handshakes.len(), "handshake"),
                        if report.misses > 0 {
                            format!(", {} not in the archive", report.misses)
                        } else {
                            String::new()
                        },
                        if warm { " (warm-up)" } else { "" }
                    )
                } else {
                    format!("FAILED: {}", page.error.as_deref().unwrap_or("unknown"))
                }
            );
            println!("{line}");
            let row = Row {
                site,
                profile,
                arm,
                round,
                warmup: warm,
                page,
                report,
                emu,
            };
            rec(
                &mut ledger,
                if row.page.ok { "pageload.load" } else { "pageload.failure" },
                format!(
                    "site={} profile={} tier={} round={round} warmup={warm} ttfb_ms={} fcp_ms={} lcp_ms={} load_ms={} requests={} misses={} origins={} error={}",
                    sites[site],
                    p.key,
                    arm.label(),
                    opt(row.page.ttfb),
                    opt(row.page.fcp),
                    opt(row.page.lcp),
                    opt(row.page.load),
                    row.report.requests,
                    row.report.misses,
                    row.report.handshakes.len(),
                    row.page.error.as_deref().unwrap_or("")
                ),
            );
            rows.push(row);
        }
        if round + 1 < rounds {
            let per = began.elapsed().as_secs_f64() / done as f64;
            let left = (total - done) as f64 * per;
            println!(
                "Round {} of {rounds} done; about {} left.",
                round + 1,
                count((left / 60.0).round() as usize, "minute")
            );
        }
    }
    browser.stop();
    if let Some(round) = stopped_at {
        println!(
            "\nStopped by Ctrl-C after {round} of {}; saving what was measured.",
            count(rounds, "round")
        );
        rec(
            &mut ledger,
            "run.stopped",
            format!("reason=ctrl-c completed_rounds={round} planned_rounds={rounds}"),
        );
    }
    let c = &lab.counts;
    rec(
        &mut ledger,
        "replay.totals",
        format!(
            "connections={} failed_handshakes={} requests={} misses={} fuzzy={} bad_requests={}",
            c.connections.load(Ordering::Relaxed),
            c.failed_handshakes.load(Ordering::Relaxed),
            c.requests.load(Ordering::Relaxed),
            c.misses.load(Ordering::Relaxed),
            c.fuzzy.load(Ordering::Relaxed),
            c.bad_requests.load(Ordering::Relaxed)
        ),
    );

    let run_id = format!("pageloads-{file_stamp}");
    let mut csv = format!("{CSV_HEADER}\n");
    for r in &rows {
        csv.push_str(&r.csv(&run_id, &sites, &plan.profiles));
        csv.push('\n');
    }
    let mut summary = format!("{SUMMARY_HEADER}\n");
    println!(
        "\nMedians over counted loads, each with its 95% bootstrap interval ({} resamples, seed {}).",
        stats::RESAMPLES,
        plan.seed
    );
    for (si, site) in sites.iter().enumerate() {
        println!("\n{site}\n");
        println!("| Profile | Arm | OK | TTFB ms | FCP ms | LCP ms | 95% interval | Onload ms | 95% interval | Origins |");
        println!("|---|---|---|---|---|---|---|---|---|---|");
        for (pi, p) in plan.profiles.iter().enumerate() {
            for arm in &plan.arms {
                let set: Vec<&Row> = rows
                    .iter()
                    .filter(|r| !r.warmup && r.site == si && r.profile == pi && r.arm == *arm)
                    .collect();
                if set.is_empty() {
                    continue;
                }
                let ok: Vec<&&Row> = set.iter().filter(|r| r.page.ok).collect();
                let pick = |f: &dyn Fn(&Page) -> Option<f64>| -> Vec<f64> {
                    ok.iter().filter_map(|r| f(&r.page)).collect()
                };
                let ttfb = pick(&|p| p.ttfb);
                let fcp = pick(&|p| p.fcp);
                let lcp = pick(&|p| p.lcp);
                let load = pick(&|p| p.load);
                let series = |m: &str| format!("{site} {} {} {m}", p.key, arm.label());
                let ci_ttfb = interval(&ttfb, plan.seed, &series("ttfb"));
                let ci_fcp = interval(&fcp, plan.seed, &series("fcp"));
                let ci_lcp = interval(&lcp, plan.seed, &series("lcp"));
                let ci_load = interval(&load, plan.seed, &series("load"));
                let requests: Vec<f64> = ok.iter().map(|r| r.report.requests as f64).collect();
                let origins: Vec<f64> = ok
                    .iter()
                    .map(|r| r.report.handshakes.len() as f64)
                    .collect();
                let misses: u64 = ok.iter().map(|r| r.report.misses).sum();
                summary.push_str(&format!(
                    "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
                    quote(site),
                    p.key,
                    arm.label(),
                    set.len(),
                    ok.len(),
                    opt(median(&ttfb)),
                    ci_ttfb.0,
                    ci_ttfb.1,
                    opt(median(&fcp)),
                    ci_fcp.0,
                    ci_fcp.1,
                    opt(median(&lcp)),
                    ci_lcp.0,
                    ci_lcp.1,
                    opt(median(&load)),
                    ci_load.0,
                    ci_load.1,
                    opt(median(&requests)),
                    opt(median(&origins)),
                    misses
                ));
                let line = format!(
                    "| {} | {} | {}/{} | {} | {} | {} | {} to {} | {} | {} to {} | {} |",
                    p.name,
                    arm.name(),
                    ok.len(),
                    set.len(),
                    opt(median(&ttfb)),
                    opt(median(&fcp)),
                    opt(median(&lcp)),
                    ci_lcp.0,
                    ci_lcp.1,
                    opt(median(&load)),
                    ci_load.0,
                    ci_load.1,
                    opt(median(&origins))
                );
                println!("{line}");
                rec(&mut ledger, "run.summary", line);
            }
        }
    }
    std::fs::create_dir_all(&plan.out).map_err(|e| format!("{}: {e}", plan.out.display()))?;
    let csv_name = format!("{run_id}.csv");
    let summary_name = format!("{run_id}-summary.csv");
    rec(
        &mut ledger,
        "pageload.results",
        format!(
            "file={csv_name} rows={} sha3-512={}",
            rows.len(),
            digest(csv.as_bytes())
        ),
    );
    rec(
        &mut ledger,
        "pageload.summary",
        format!(
            "file={summary_name} sha3-512={}",
            digest(summary.as_bytes())
        ),
    );
    if !shots.is_empty() {
        std::fs::create_dir_all(&shots_dir).map_err(|e| format!("{}: {e}", shots_dir.display()))?;
        for (name, jpg) in &shots {
            write_new(&shots_dir.join(name), jpg).map_err(|e| format!("{name}: {e}"))?;
            rec(
                &mut ledger,
                "pageload.screenshot",
                format!("file={name} sha3-512={}", digest(jpg)),
            );
        }
    }
    rec(
        &mut ledger,
        "run.end",
        format!("duration_ms={} loads={}", now_ms() - started, rows.len()),
    );
    let (text, key) = seal(&ledger)?;
    for (name, body) in [
        (csv_name.clone(), csv.into_bytes()),
        (summary_name, summary.into_bytes()),
        (format!("{run_id}.ledger"), text.into_bytes()),
    ] {
        write_new(&plan.out.join(&name), &body)
            .map_err(|e| format!("could not write {name}: {e}"))?;
    }
    println!("\nResults: {}", plan.out.join(&csv_name).display());
    println!(
        "Summary and sealed ledger beside it (seal key {key}){}.",
        if shots.is_empty() {
            String::new()
        } else {
            format!(", screenshots in {}", shots_dir.display())
        }
    );
    drop(lab);
    Ok(())
}

/// Archive summary for `inspect`.
pub fn describe(a: &Archive) -> String {
    let mut s = format!(
        "{}, {}, {:.1} MB of bodies, {}, recorded by {} with seed {}.\n",
        count(a.meta.sites.len(), "site"),
        count(a.exchanges.len(), "exchange"),
        a.body_bytes() as f64 / 1e6,
        count(a.origins().len(), "origin"),
        a.meta.browser,
        a.meta.seed
    );
    for site in &a.meta.sites {
        s.push_str(&format!("  {site}\n"));
    }
    s.push_str(&format!("SHA3-512 {}\n", a.digest));
    s
}
