//! caltrop-pageload: record sites into an archive, then load them in Chrome
//! over every arm and network profile, or watch one arm in a visible window.

use caltrop_netem::profile::{self as netem_profile, Overrides};
use caltrop_netem::record::{count, data_dir, now_ms, slug};
use caltrop_pageload::archive::Archive;
use caltrop_pageload::chrome;
use caltrop_pageload::front::RecorderOptions;
use caltrop_pageload::lab::{steady_script, Browser, Lab, Waits};
use caltrop_pageload::{record, run};
use caltrop_quic::Arm;
use std::path::PathBuf;
use std::time::Duration;

const HELP: &str = "Usage: caltrop-pageload COMMAND [options]

Commands:
  record    load sites in Chrome over the real internet and save every exchange
            into an archive, then check the archive replays them
  run       load the archive's sites in Chrome over every tier and network profile
  view      open one tier and profile in a visible Chrome window to browse by hand
  inspect   describe an archive

record options:
  --sites FILE        one URL per line, # for notes (or give --site URL, repeatable)
  --name TEXT         archive name (default corpus)
  --out DIR           where the archive goes (default data/archives)
  --no-check          skip the replay check after recording

run options:
  --archive FILE      the archive to replay (required)
  --site URL          only this site (repeatable; default every site in the archive)
  --tiers LIST        0, 0m, 1, 2, 3, 4, tls, tls-classic, tiers or all
                      (default the six tiers and tls)
  --profile LIST      lab, broadband, mobile, transcontinental, lossy, unshaped, all,
                      or a profile file from caltrop-netem probe (default all)
  --loads N           counted loads per site, profile and tier (default 10)
  --warmup N          marked warm-up rounds first (default 1)
  --seed N            seed for the order, the emulator and the intervals (default: now)
  --timeout S         longest wait for a page's load event (default 60)
  --screenshots       save a screenshot of each site, profile and tier
  --out DIR           where results go (default data/pageloads)
  --initial-window N  initial congestion window in bytes (default 12000, quinn's)
PROFILE_OVERRIDES

view options:
  --archive FILE      the archive (required)
  --site URL          page to open first (default the archive's first site)
  --tier T            tier or baseline (default 4)
  --profile P         network profile (default mobile)

Every command:
  --chrome PATH       Chrome to use (default: the installed Google Chrome)
  --show              show Chrome's window (record and run hide it otherwise)
  --chrome-arg ARG    pass one more switch to Chrome (repeatable)";

fn help() -> String {
    HELP.replace("PROFILE_OVERRIDES", netem_profile::OVERRIDE_HELP)
}

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("{}", caltrop_core::provenance::sentence(&msg.to_string()));
    std::process::exit(1);
}

struct Opts {
    flags: Vec<(String, Option<String>)>,
}

impl Opts {
    fn parse(rest: &[String]) -> Opts {
        let lone = ["--no-check", "--screenshots", "--show", "-h", "--help"];
        let mut flags = Vec::new();
        let mut i = 0;
        while i < rest.len() {
            let f = rest[i].clone();
            if lone.contains(&f.as_str()) {
                flags.push((f, None));
                i += 1;
            } else {
                let v = rest
                    .get(i + 1)
                    .cloned()
                    .unwrap_or_else(|| fail(format!("{f} needs a value")));
                flags.push((f, Some(v)));
                i += 2;
            }
        }
        Opts { flags }
    }

    fn has(&self, f: &str) -> bool {
        self.flags.iter().any(|(k, _)| k == f)
    }

    fn one(&self, f: &str) -> Option<String> {
        self.flags
            .iter()
            .rev()
            .find(|(k, _)| k == f)
            .and_then(|(_, v)| v.clone())
    }

    fn all(&self, f: &str) -> Vec<String> {
        self.flags
            .iter()
            .filter(|(k, _)| k == f)
            .filter_map(|(_, v)| v.clone())
            .collect()
    }

    fn check(&self, allowed: &[&str]) {
        for (k, _) in &self.flags {
            let common = ["--chrome", "--show", "--chrome-arg", "-h", "--help"];
            if !allowed.contains(&k.as_str())
                && !common.contains(&k.as_str())
                && !netem_profile::OVERRIDE_FLAGS.contains(&k.as_str())
            {
                fail(format!("unknown option {k}\n\n{}", help()));
            }
        }
        if self.has("-h") || self.has("--help") {
            println!("{}", help());
            std::process::exit(0);
        }
    }

    fn number<T: std::str::FromStr>(&self, f: &str, default: T) -> T {
        match self.one(f) {
            None => default,
            Some(v) => v
                .parse()
                .unwrap_or_else(|_| fail(format!("{f} needs a number, not {v:?}"))),
        }
    }

    fn chrome(&self) -> chrome::Options {
        let exe = chrome::find(self.one("--chrome").as_deref().map(std::path::Path::new))
            .unwrap_or_else(|e| fail(e));
        chrome::Options {
            exe,
            show: self.has("--show"),
            tls_port: 0,
            http_port: 0,
            spki: String::new(),
            width: 1366,
            height: 768,
            extra: self.all("--chrome-arg"),
        }
    }

    fn overrides(&self) -> Overrides {
        let mut o = Overrides::default();
        for (k, v) in &self.flags {
            if let Some(v) = v {
                o.take(k, v).unwrap_or_else(|e| fail(e));
            }
        }
        o
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        println!("{}", help());
        return;
    };
    let opts = Opts::parse(&args[1..]);
    match cmd {
        "record" => cmd_record(&opts),
        "run" => cmd_run(&opts),
        "view" => cmd_view(&opts),
        "inspect" => {
            opts.check(&["--archive"]);
            let path = opts
                .one("--archive")
                .unwrap_or_else(|| fail("--archive FILE is required"));
            let a = Archive::read(std::path::Path::new(&path)).unwrap_or_else(|e| fail(e));
            print!("{}", run::describe(&a));
        }
        "-h" | "--help" | "help" => println!("{}", help()),
        other => fail(format!("unknown command {other:?}\n\n{}", help())),
    }
}

fn cmd_record(o: &Opts) {
    o.check(&["--sites", "--site", "--name", "--out", "--no-check"]);
    let mut sites = Vec::new();
    if let Some(file) = o.one("--sites") {
        let text = std::fs::read_to_string(&file).unwrap_or_else(|e| fail(format!("{file}: {e}")));
        sites = record::read_sites(&text).unwrap_or_else(|e| fail(format!("{file}: {e}")));
    }
    for s in o.all("--site") {
        record::check_site(&s).unwrap_or_else(|e| fail(e));
        if !sites.contains(&s) {
            sites.push(s);
        }
    }
    if sites.is_empty() {
        fail("give --sites FILE or at least one --site URL");
    }
    let name = slug(&o.one("--name").unwrap_or_else(|| "corpus".into()));
    let plan = record::Plan {
        sites,
        out: o
            .one("--out")
            .map_or_else(|| data_dir("archives"), PathBuf::from),
        name,
        chrome: o.chrome(),
        options: RecorderOptions::default(),
        check: !o.has("--no-check"),
    };
    record::record(plan).unwrap_or_else(|e| fail(e));
}

fn cmd_run(o: &Opts) {
    o.check(&[
        "--archive",
        "--site",
        "--tiers",
        "--profile",
        "--loads",
        "--warmup",
        "--seed",
        "--timeout",
        "--screenshots",
        "--out",
        "--initial-window",
    ]);
    let archive = PathBuf::from(
        o.one("--archive")
            .unwrap_or_else(|| fail("--archive FILE is required")),
    );
    let arms = match o.one("--tiers") {
        Some(t) => Arm::parse_list(&t).unwrap_or_else(|e| fail(e)),
        None => Arm::standard(),
    };
    let mut profiles =
        netem_profile::resolve_list(&o.one("--profile").unwrap_or_else(|| "all".into()))
            .unwrap_or_else(|e| fail(e));
    let ov = o.overrides();
    if !ov.is_empty() {
        if profiles.len() != 1 {
            fail("link options like --rtt apply to a single --profile");
        }
        profiles = vec![ov.apply(&profiles[0]).unwrap_or_else(|e| fail(e))];
    }
    let loads: usize = o.number("--loads", 10);
    let warmup: usize = o.number("--warmup", 1);
    if loads == 0 || loads > 1000 || warmup > 20 {
        fail("--loads is 1 to 1000 and --warmup at most 20");
    }
    let sites = o.all("--site");
    let mut tuning = caltrop_quic::Tuning::default();
    if let Some(w) = o.one("--initial-window") {
        tuning.initial_window =
            Some(caltrop_quic::parse_initial_window(&w).unwrap_or_else(|e| fail(e)));
    }
    let plan = run::Plan {
        archive,
        sites: if sites.is_empty() { None } else { Some(sites) },
        arms,
        profiles,
        loads,
        warmup,
        seed: o.number("--seed", now_ms()),
        waits: Waits {
            load: Duration::from_secs(o.number("--timeout", 60u64).clamp(5, 600)),
            ..Waits::default()
        },
        screenshots: o.has("--screenshots"),
        out: o
            .one("--out")
            .map_or_else(|| data_dir("pageloads"), PathBuf::from),
        chrome: o.chrome(),
        tuning,
    };
    run::run(plan).unwrap_or_else(|e| fail(e));
}

fn cmd_view(o: &Opts) {
    o.check(&["--archive", "--site", "--tier", "--profile"]);
    let path = o
        .one("--archive")
        .unwrap_or_else(|| fail("--archive FILE is required"));
    let archive =
        std::sync::Arc::new(Archive::read(std::path::Path::new(&path)).unwrap_or_else(|e| fail(e)));
    let site = o
        .one("--site")
        .unwrap_or_else(|| archive.meta.sites[0].clone());
    let arm = Arm::from_label(&o.one("--tier").unwrap_or_else(|| "4".into()))
        .unwrap_or_else(|| fail("--tier is 0, 0m, 1, 2, 3, 4, tls or tls-classic"));
    let base = netem_profile::resolve(&o.one("--profile").unwrap_or_else(|| "mobile".into()))
        .unwrap_or_else(|e| fail(e));
    let profile = o.overrides().apply(&base).unwrap_or_else(|e| fail(e));
    println!(
        "Starting the replay servers and the {} link...",
        profile.name
    );
    let lab = Lab::start(
        archive.clone(),
        &[arm],
        &profile,
        now_ms(),
        caltrop_netem::Clock::calibrate(),
        caltrop_quic::Tuning::default(),
    )
    .unwrap_or_else(|e| fail(e));
    lab.begin(arm, &profile).unwrap_or_else(|e| fail(e));
    let mut options = o.chrome();
    options.show = true;
    options.tls_port = lab.front.tls_port;
    options.http_port = lab.front.http_port;
    options.spki = lab.front.ca.spki_hash().to_string();
    let mut browser = Browser::start(&options).unwrap_or_else(|e| fail(e));
    let script = steady_script(archive.meta.seed, archive.meta.clock_ms);
    let (_, _, session) = browser.open(&script).unwrap_or_else(|e| fail(e));
    if let Err(e) = browser.navigate(&session, &site, Duration::from_secs(90)) {
        eprintln!("{e}");
    }
    println!(
        "Chrome is showing {site} over {}. The link is {}. Browse within the recorded pages; press Ctrl-C here to finish.",
        arm.name(),
        profile.summary()
    );
    lab.rt.block_on(async {
        let _ = tokio::signal::ctrl_c().await;
    });
    let (r, e) = lab.end();
    println!(
        "\n{} ({} not in the archive), {}, {} bytes down, {} up, {} dropped by the link.",
        count(r.requests as usize, "request"),
        r.misses,
        count(r.handshakes.len(), "handshake"),
        r.rx_bytes,
        r.tx_bytes,
        count(e.drops() as usize, "datagram")
    );
    for h in &r.handshakes {
        println!(
            "  {} {:.1} ms{}",
            h.origin,
            h.ms,
            if h.ok { "" } else { " (failed)" }
        );
    }
    browser.stop();
}
