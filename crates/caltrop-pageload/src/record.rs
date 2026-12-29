//! Recording sites into an archive with the same Chrome and the same page
//! script the experiment will use, then checking that every site replays
//! from the archive alone.

use crate::archive::{Archive, Meta};
use crate::chrome;
use crate::front::{FrontEnd, Recorder, RecorderOptions, Upstream};
use crate::lab::{steady_script, Browser, Lab, Waits};
use caltrop_core::ledger::Ledger;
use caltrop_core::params::TierId;
use caltrop_netem::record::{count, digest, now_ms, seal, slug, stamps, write_new};
use caltrop_netem::{Clock, Profile};
use caltrop_quic::Arm;
use rand::RngExt as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Plan {
    pub sites: Vec<String>,
    pub out: PathBuf,
    pub name: String,
    pub chrome: chrome::Options,
    pub options: RecorderOptions,
    pub check: bool,
}

/// Reads a sites file: one URL per line, `#` starts a note.
pub fn read_sites(text: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        check_site(line)?;
        if !out.iter().any(|s| s == line) {
            out.push(line.to_string());
        }
    }
    if out.is_empty() {
        return Err("the sites file lists no URLs".into());
    }
    Ok(out)
}

/// A site must be an absolute http or https URL with a host.
pub fn check_site(url: &str) -> Result<(), String> {
    let uri: http::Uri = url.parse().map_err(|_| format!("{url:?} is not a URL"))?;
    match (uri.scheme_str(), uri.host()) {
        (Some("https" | "http"), Some(h)) if !h.is_empty() => Ok(()),
        _ => Err(format!(
            "{url:?} must start with https:// or http:// and name a host"
        )),
    }
}

/// Records every site, writes the archive and its sealed ledger, and
/// returns the archive's path.
pub fn record(plan: Plan) -> Result<PathBuf, String> {
    let started = now_ms();
    let (file_stamp, human) = stamps(started);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let recorder = Arc::new(Recorder::new(plan.options.clone())?);
    let front = rt
        .block_on(FrontEnd::start(Upstream::Record(recorder.clone())))
        .map_err(|e| e.to_string())?;
    let mut options = plan.chrome.clone();
    options.tls_port = front.tls_port;
    options.http_port = front.http_port;
    options.spki = front.ca.spki_hash().to_string();
    let mut browser = Browser::start(&options)?;
    let browser_version = browser.version.clone();
    let seed: u32 = rand::rng().random();
    let clock_ms = started;
    let script = steady_script(seed, clock_ms);
    println!(
        "Recording {} with {}, {human}.",
        count(plan.sites.len(), "site"),
        browser.version
    );
    let waits = Waits {
        load: Duration::from_secs(90),
        quiet: Duration::from_secs(3),
        settle: Duration::from_secs(30),
    };
    let mut ledger = Ledger::new();
    let rec = |l: &mut Ledger, kind: &str, data: String| {
        let _ = l.append(now_ms(), kind, &data);
    };
    rec(
        &mut ledger,
        "record.start",
        format!(
            "sites={} browser={} os={} seed={seed} clock_ms={clock_ms} version={}",
            plan.sites.len(),
            browser.version,
            std::env::consts::OS,
            env!("CARGO_PKG_VERSION")
        ),
    );
    let who = caltrop_core::provenance::Provenance::here();
    rec(&mut ledger, "run.provenance", who.entry());
    println!("{}.", who.line());
    rec(
        &mut ledger,
        "record.chrome",
        format!(
            "exe={} flags={}",
            options.exe.display(),
            browser.flags.join(" ")
        ),
    );
    let mut shots: Vec<(String, Vec<u8>)> = Vec::new();
    let mut before = 0usize;
    for site in &plan.sites {
        let front2 = front.clone();
        let activity = move || front2.activity();
        let page = match browser.load(site, &script, waits, true, &activity) {
            Ok(p) => p,
            Err(e) => {
                let _ = browser.restart();
                crate::lab::Page {
                    error: Some(e),
                    ..Default::default()
                }
            }
        };
        let now = recorder.exchanges.lock().map(|e| e.len()).unwrap_or(0);
        println!(
            "{site}: {} recorded{}",
            count(now - before, "request"),
            if page.ok {
                format!(", loaded in {:.0} ms", page.load.unwrap_or(0.0))
            } else {
                format!(", FAILED: {}", page.error.as_deref().unwrap_or("unknown"))
            }
        );
        rec(
            &mut ledger,
            if page.ok {
                "record.site"
            } else {
                "record.failure"
            },
            format!(
                "site={site} requests={} load_ms={} error={}",
                now - before,
                page.load.map(|v| format!("{v:.0}")).unwrap_or_default(),
                page.error.as_deref().unwrap_or("")
            ),
        );
        before = now;
        if let Some(jpg) = page.screenshot {
            shots.push((format!("{}.jpg", slug(site)), jpg));
        }
    }
    browser.stop();
    let exchanges =
        std::mem::take(&mut *recorder.exchanges.lock().map_err(|_| "recorder poisoned")?);
    if exchanges.is_empty() {
        return Err(
            "nothing was recorded; check the sites and this machine's internet connection".into(),
        );
    }
    let archive = Archive::new(
        Meta {
            sites: plan.sites.clone(),
            recorded_unix_ms: started,
            browser: browser_version,
            seed,
            clock_ms,
            tool: format!("caltrop-pageload {}", env!("CARGO_PKG_VERSION")),
        },
        exchanges,
    );
    let bytes = archive.encode();
    let archive = Arc::new(Archive::decode(&bytes)?);
    println!(
        "\nArchive: {}, {:.1} MB of bodies, {}. Upstream failures: {}.",
        count(archive.exchanges.len(), "exchange"),
        archive.body_bytes() as f64 / 1e6,
        count(archive.origins().len(), "origin"),
        recorder.errors()
    );
    for (url, reason) in recorder.failures() {
        println!(
            "  Failed: {url} ({})",
            caltrop_core::provenance::sentence(&reason)
        );
    }
    drop(front);
    drop(rt);

    if plan.check {
        println!("Checking that every site replays from the archive alone...");
        let profile = Profile::named("unshaped").expect("named profile");
        let arm = Arm::Caltrop(TierId::T0);
        let lab = Lab::start(
            archive.clone(),
            &[arm],
            &profile,
            started,
            Clock::calibrate(),
            caltrop_quic::Tuning::default(),
        )?;
        let mut options = plan.chrome.clone();
        options.tls_port = lab.front.tls_port;
        options.http_port = lab.front.http_port;
        options.spki = lab.front.ca.spki_hash().to_string();
        let mut browser = Browser::start(&options)?;
        println!("| Site | Requests | Served from the archive | Nearest match | Missing |");
        println!("|---|---|---|---|---|");
        for site in &plan.sites {
            lab.begin(arm, &profile)?;
            let front = lab.front.clone();
            let activity = move || front.activity();
            let page = browser.load(site, &script, Waits::default(), false, &activity);
            let (r, _) = lab.end();
            let ok = page.as_ref().map(|p| p.ok).unwrap_or(false);
            println!(
                "| {site} | {} | {} | {} | {} |{}",
                r.requests,
                r.requests.saturating_sub(r.misses + r.fuzzy),
                r.fuzzy,
                r.misses,
                if ok { "" } else { " failed to load" }
            );
            rec(
                &mut ledger,
                "record.check",
                format!(
                    "site={site} ok={ok} requests={} exact={} fuzzy={} misses={}",
                    r.requests,
                    r.requests.saturating_sub(r.misses + r.fuzzy),
                    r.fuzzy,
                    r.misses
                ),
            );
        }
        browser.stop();
    }

    let stem = format!("{}-{file_stamp}", plan.name);
    let archive_name = format!("{stem}.archive");
    rec(
        &mut ledger,
        "record.archive",
        format!(
            "file={archive_name} exchanges={} bytes={} sha3-512={}",
            archive.exchanges.len(),
            bytes.len(),
            archive.digest
        ),
    );
    let shots_dir = plan.out.join(format!("{stem}-shots"));
    for (name, jpg) in &shots {
        rec(
            &mut ledger,
            "record.screenshot",
            format!("file={name} sha3-512={}", digest(jpg)),
        );
    }
    rec(
        &mut ledger,
        "record.end",
        format!("duration_ms={}", now_ms() - started),
    );
    let (text, key) = seal(&ledger)?;
    std::fs::create_dir_all(&plan.out).map_err(|e| format!("{}: {e}", plan.out.display()))?;
    let path = plan.out.join(&archive_name);
    write_new(&path, &bytes).map_err(|e| format!("could not write {}: {e}", path.display()))?;
    write_new(&plan.out.join(format!("{stem}.ledger")), text.as_bytes())
        .map_err(|e| format!("could not write the ledger: {e}"))?;
    if !shots.is_empty() {
        std::fs::create_dir_all(&shots_dir).map_err(|e| e.to_string())?;
        for (name, jpg) in &shots {
            write_new(&shots_dir.join(name), jpg).map_err(|e| format!("{name}: {e}"))?;
        }
    }
    println!(
        "\nArchive: {}\nSealed ledger beside it (seal key {key}).",
        path.display()
    );
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sites_files_take_urls_and_notes() {
        let s = read_sites("# corpus\nhttps://www.example.com/\n\nhttp://a.test/x # note\nhttps://www.example.com/\n").unwrap();
        assert_eq!(s, vec!["https://www.example.com/", "http://a.test/x"]);
        assert!(read_sites("ftp://x\n").is_err());
        assert!(read_sites("# nothing\n").is_err());
        assert!(check_site("example.com").is_err());
    }
}
