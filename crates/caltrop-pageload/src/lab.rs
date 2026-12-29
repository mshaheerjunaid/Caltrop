//! The bench a page load runs on: replay servers, the emulated link, the
//! front end and the browser, and one page load from start to finish.

use crate::archive::Archive;
use crate::cdp::Cdp;
use crate::chrome::{self, Chrome};
use crate::front::{FrontEnd, LoadSession, SessionReport, Upstream};
use crate::replay;
use caltrop_core::params::TierId;
use caltrop_core::testing::TestPki;
use caltrop_netem::{Clock, Emulator, Profile};
use caltrop_quic::baseline::{self, BaselinePki};
use caltrop_quic::{Arm, CaltropClientConfig};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The name every arm asks the replay server for. Origins travel inside
/// each request, as they would to a server that hosts many sites.
pub const SERVER_NAME: &str = "replay.caltrop.test";

const STEADY_JS: &str = include_str!("js/steady.js");
const METRICS_JS: &str = include_str!("js/metrics.js");

/// The page script for an archive's seed and clock.
pub fn steady_script(seed: u32, clock_ms: u64) -> String {
    STEADY_JS
        .replace("__SEED__", &seed.to_string())
        .replace("__CLOCK_MS__", &clock_ms.to_string())
}

/// Replay servers, link emulator, client endpoint and front end.
pub struct Lab {
    pub rt: tokio::runtime::Runtime,
    pub front: Arc<FrontEnd>,
    pub emu: Emulator,
    caltrop_addr: SocketAddr,
    tls_addr: SocketAddr,
    client: quinn::Endpoint,
    configs: Vec<(Arm, quinn::ClientConfig)>,
    pub counts: Arc<replay::Counts>,
    pub chain_bytes: usize,
    _servers: [quinn::Endpoint; 2],
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

impl Lab {
    /// Starts everything for `archive`. Generating the Caltrop PKI includes
    /// SQIsign key generation, so this takes a few seconds.
    pub fn start(
        archive: Arc<Archive>,
        arms: &[Arm],
        first: &Profile,
        seed: u64,
        clock: Clock,
        tuning: caltrop_quic::Tuning,
    ) -> Result<Lab, String> {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .max(2);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_all()
            .build()
            .map_err(err)?;
        let guard = rt.enter();
        let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
        let pki = TestPki::generate(SERVER_NAME, 1024, &mut rng);
        let base = BaselinePki::generate(SERVER_NAME)?;
        let (core, trust, _) = pki.into_server_config(&TierId::ALL);
        let core = core.with_signer(caltrop_quic::batch_signer(
            caltrop_quic::default_batch_signers(),
        ));
        let transport = replay::transport(tuning);
        let mut caltrop_sc = caltrop_quic::tuned_server_config(core, tuning);
        caltrop_sc.transport_config(transport.clone());
        let mut tls_sc = base.server_config(tuning)?;
        tls_sc.transport_config(transport.clone());
        let loopback: SocketAddr = "127.0.0.1:0".parse().expect("valid");
        let caltrop = caltrop_quic::endpoint(loopback, Some(caltrop_sc)).map_err(err)?;
        let tls = caltrop_quic::endpoint(loopback, Some(tls_sc)).map_err(err)?;
        let counts = Arc::new(replay::Counts::default());
        tokio::spawn(replay::serve(
            caltrop.clone(),
            archive.clone(),
            counts.clone(),
        ));
        tokio::spawn(replay::serve(tls.clone(), archive, counts.clone()));
        let caltrop_addr = caltrop.local_addr().map_err(err)?;
        let tls_addr = tls.local_addr().map_err(err)?;
        let client = caltrop_quic::endpoint(loopback, None).map_err(err)?;
        let trust = Arc::new(trust);
        let mut configs = Vec::new();
        for arm in arms {
            let mut cfg = match arm {
                Arm::Caltrop(t) => caltrop_quic::tuned_client_config(
                    CaltropClientConfig {
                        offered: vec![*t],
                        pin: None,
                        trust: trust.clone(),
                    },
                    tuning,
                ),
                Arm::Tls(g) => baseline::client_config(&base.root, *g, tuning)?,
            };
            cfg.transport_config(transport.clone());
            configs.push((*arm, cfg));
        }
        let emu =
            Emulator::start_with_clock(loopback, caltrop_addr, first, seed, clock).map_err(err)?;
        drop(guard);
        let front = rt
            .block_on(FrontEnd::start(Upstream::Replay))
            .map_err(err)?;
        Ok(Lab {
            rt,
            front,
            emu,
            caltrop_addr,
            tls_addr,
            client,
            configs,
            counts,
            chain_bytes: base.chain_bytes(),
            _servers: [caltrop, tls],
        })
    }

    /// Points the link at the arm's server under `profile` and opens a new
    /// load on the front end. Waits for the link to drain first.
    pub fn begin(&self, arm: Arm, profile: &Profile) -> Result<Arc<LoadSession>, String> {
        self.emu.wait_idle(Duration::from_secs(5));
        let upstream = match arm {
            Arm::Caltrop(_) => self.caltrop_addr,
            Arm::Tls(_) => self.tls_addr,
        };
        if self.emu.upstream() != upstream {
            self.emu.set_upstream(upstream);
        }
        if self.emu.profile() != *profile {
            self.emu.set_profile(profile)?;
        }
        self.emu.reset_report();
        let config = self
            .configs
            .iter()
            .find(|(a, _)| *a == arm)
            .map(|(_, c)| c.clone())
            .ok_or_else(|| format!("no configuration for {}", arm.name()))?;
        let session = LoadSession::new(
            self.client.clone(),
            self.emu.local_addr(),
            config,
            SERVER_NAME,
        );
        self.front.begin(session.clone());
        Ok(session)
    }

    /// Ends the load, closing its connections, and reports it with the
    /// link's own counts.
    pub fn end(&self) -> (SessionReport, caltrop_netem::Report) {
        let report = self.front.end().unwrap_or_default();
        self.emu.wait_idle(Duration::from_secs(5));
        (report, self.emu.report())
    }
}

/// The page's own timings and what the browser saw.
#[derive(Clone, Debug, Default)]
pub struct Page {
    pub ok: bool,
    pub error: Option<String>,
    pub ttfb: Option<f64>,
    pub fcp: Option<f64>,
    pub lcp: Option<f64>,
    pub dcl: Option<f64>,
    pub load: Option<f64>,
    pub resources: u64,
    pub final_url: String,
    pub wall_ms: f64,
    pub screenshot: Option<Vec<u8>>,
}

/// How long to wait, and for what.
#[derive(Clone, Copy, Debug)]
pub struct Waits {
    /// Longest wait for the load event.
    pub load: Duration,
    /// The network must be quiet this long after the load event.
    pub quiet: Duration,
    /// Longest wait for quiet.
    pub settle: Duration,
}

impl Default for Waits {
    fn default() -> Waits {
        Waits {
            load: Duration::from_secs(60),
            quiet: Duration::from_secs(1),
            settle: Duration::from_secs(10),
        }
    }
}

/// Chrome and its DevTools connection.
pub struct Browser {
    chrome: Chrome,
    cdp: Cdp,
    pub version: String,
    pub flags: Vec<String>,
    options: chrome::Options,
}

const CALL: Duration = Duration::from_secs(20);

fn str_of<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("DevTools answer without {key}"))
}

impl Browser {
    pub fn start(options: &chrome::Options) -> Result<Browser, String> {
        let chrome = Chrome::launch(options)?;
        let mut cdp = Cdp::connect(chrome.port, &chrome.ws_path)?;
        let v = cdp.call("Browser.getVersion", json!({}), None, CALL)?;
        let version = v
            .get("product")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let flags = chrome.flags.clone();
        Ok(Browser {
            chrome,
            cdp,
            version,
            flags,
            options: options.clone(),
        })
    }

    /// Stops this Chrome and starts a fresh one, after a crash or a hang.
    pub fn restart(&mut self) -> Result<(), String> {
        let _ = self
            .cdp
            .call("Browser.close", json!({}), None, Duration::from_secs(3));
        self.chrome.stop();
        *self = Browser::start(&self.options)?;
        Ok(())
    }

    pub fn stop(mut self) {
        let _ = self
            .cdp
            .call("Browser.close", json!({}), None, Duration::from_secs(3));
        self.chrome.stop();
    }

    /// Opens a fresh browser context and a page in it, with `script`
    /// installed. Returns the context, target and session ids.
    pub fn open(&mut self, script: &str) -> Result<(String, String, String), String> {
        let ctx = self
            .cdp
            .call("Target.createBrowserContext", json!({}), None, CALL)?;
        let ctx = str_of(&ctx, "browserContextId")?.to_string();
        let target = self.cdp.call(
            "Target.createTarget",
            json!({
                "url": "about:blank",
                "browserContextId": ctx,
                "width": self.options.width,
                "height": self.options.height,
            }),
            None,
            CALL,
        )?;
        let target = str_of(&target, "targetId")?.to_string();
        let attached = self.cdp.call(
            "Target.attachToTarget",
            json!({ "targetId": target, "flatten": true }),
            None,
            CALL,
        )?;
        let session = str_of(&attached, "sessionId")?.to_string();
        self.cdp
            .call("Page.enable", json!({}), Some(&session), CALL)?;
        self.cdp.call(
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": script }),
            Some(&session),
            CALL,
        )?;
        Ok((ctx, target, session))
    }

    /// Navigates the page and waits for its load event, accepting any
    /// dialog the page raises on the way.
    pub fn navigate(&mut self, session: &str, url: &str, limit: Duration) -> Result<(), String> {
        let nav = self
            .cdp
            .call("Page.navigate", json!({ "url": url }), Some(session), CALL)?;
        if let Some(e) = nav.get("errorText").and_then(Value::as_str) {
            return Err(format!("navigation failed: {e}"));
        }
        let end = Instant::now() + limit;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(format!("no load event within {} s", limit.as_secs()));
            }
            let ev = self.cdp.wait_for(left.min(Duration::from_secs(1)), |v| {
                v.get("sessionId").and_then(Value::as_str) == Some(session)
                    && matches!(
                        v.get("method").and_then(Value::as_str),
                        Some(
                            "Page.loadEventFired"
                                | "Page.javascriptDialogOpening"
                                | "Inspector.targetCrashed"
                        )
                    )
            })?;
            match ev
                .as_ref()
                .and_then(|v| v.get("method"))
                .and_then(Value::as_str)
            {
                Some("Page.loadEventFired") => return Ok(()),
                Some("Page.javascriptDialogOpening") => {
                    let _ = self.cdp.call(
                        "Page.handleJavaScriptDialog",
                        json!({ "accept": true }),
                        Some(session),
                        CALL,
                    );
                }
                Some("Inspector.targetCrashed") => return Err("the page crashed".into()),
                _ => {}
            }
        }
    }

    /// Closes a page and its context.
    pub fn close(&mut self, ctx: &str, target: &str) {
        let _ = self.cdp.call(
            "Target.closeTarget",
            json!({ "targetId": target }),
            None,
            CALL,
        );
        let _ = self.cdp.call(
            "Target.disposeBrowserContext",
            json!({ "browserContextId": ctx }),
            None,
            CALL,
        );
        self.cdp.clear();
    }

    /// Loads `url` once in a fresh context. `activity` reports requests in
    /// flight and the time since anything moved, for the quiet wait.
    pub fn load(
        &mut self,
        url: &str,
        script: &str,
        waits: Waits,
        screenshot: bool,
        activity: &dyn Fn() -> (i64, Duration),
    ) -> Result<Page, String> {
        let (ctx, target, session) = self.open(script)?;
        let start = Instant::now();
        let mut page = Page::default();
        let navigated = self.navigate(&session, url, waits.load);
        if let Err(e) = navigated {
            page.error = Some(e);
        } else {
            let loaded = Instant::now();
            while loaded.elapsed() < waits.settle {
                let (inflight, idle) = activity();
                if inflight <= 0 && idle >= waits.quiet {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
                let _ = self.cdp.pump();
            }
            match self.cdp.call(
                "Runtime.evaluate",
                json!({ "expression": METRICS_JS, "awaitPromise": true, "returnByValue": true }),
                Some(&session),
                CALL,
            ) {
                Ok(v) => {
                    let text = v
                        .pointer("/result/value")
                        .and_then(Value::as_str)
                        .unwrap_or("{}");
                    let m: Value = serde_json::from_str(text).unwrap_or(Value::Null);
                    let f = |k: &str| m.get(k).and_then(Value::as_f64);
                    page.ttfb = f("ttfb");
                    page.fcp = f("fcp");
                    page.lcp = f("lcp");
                    page.dcl = f("dcl");
                    page.load = f("load");
                    page.resources = m.get("resources").and_then(Value::as_u64).unwrap_or(0);
                    page.final_url = m
                        .get("url")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    page.ok = page.load.is_some();
                    if !page.ok {
                        page.error = Some("the page reported no load time".into());
                    }
                }
                Err(e) => page.error = Some(e),
            }
            if screenshot {
                if let Ok(v) = self.cdp.call(
                    "Page.captureScreenshot",
                    json!({ "format": "jpeg", "quality": 80 }),
                    Some(&session),
                    CALL,
                ) {
                    page.screenshot = v
                        .get("data")
                        .and_then(Value::as_str)
                        .and_then(|d| crate::certs::base64_decode(d).ok());
                }
            }
        }
        page.wall_ms = start.elapsed().as_secs_f64() * 1000.0;
        self.close(&ctx, &target);
        Ok(page)
    }
}
