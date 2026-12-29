//! Finding and starting an unmodified Chrome.
//!
//! Chrome runs with a throwaway profile, its DevTools port on the loopback
//! interface, every host mapped to the local front end, any system proxy
//! bypassed so nothing leaves by another route, QUIC off (the
//! front end speaks HTTP/1.1 and HTTP/2, and Chrome must not race an
//! HTTP/3 attempt to a host that does not exist), background traffic off,
//! and one leaf key accepted for this run's certificates. Nothing else
//! about the browser changes, and the full flag list goes into the ledger.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// How to start Chrome.
#[derive(Clone, Debug)]
pub struct Options {
    pub exe: PathBuf,
    pub show: bool,
    pub tls_port: u16,
    pub http_port: u16,
    pub spki: String,
    pub width: u32,
    pub height: u32,
    pub extra: Vec<String>,
}

/// A running Chrome.
pub struct Chrome {
    child: Child,
    dir: PathBuf,
    pub port: u16,
    pub ws_path: String,
    pub flags: Vec<String>,
}

impl std::fmt::Debug for Chrome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Chrome")
            .field("port", &self.port)
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

fn on_path(names: &[&str]) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        for n in names {
            let p = dir.join(n);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Chrome's executable: `explicit` if given, then `CALTROP_CHROME`, then
/// the usual install places for this system.
pub fn find(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return if p.is_file() {
            Ok(p.to_path_buf())
        } else {
            Err(format!("no Chrome at {}", p.display()))
        };
    }
    if let Some(p) = std::env::var_os("CALTROP_CHROME").map(PathBuf::from) {
        if p.is_file() {
            return Ok(p);
        }
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if cfg!(windows) {
        for var in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            if let Some(base) = std::env::var_os(var) {
                candidates.push(
                    PathBuf::from(base)
                        .join("Google")
                        .join("Chrome")
                        .join("Application")
                        .join("chrome.exe"),
                );
            }
        }
    } else if cfg!(target_os = "macos") {
        candidates.push("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into());
    } else {
        candidates.push("/opt/google/chrome/chrome".into());
        if let Some(p) = on_path(&[
            "google-chrome-stable",
            "google-chrome",
            "chromium",
            "chromium-browser",
        ]) {
            candidates.push(p);
        }
    }
    candidates
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| "Chrome was not found; install Google Chrome or pass --chrome PATH".into())
}

fn fresh_dir() -> Result<PathBuf, String> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("caltrop-chrome-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(dir)
}

/// Every flag Chrome gets, apart from the profile folder.
pub fn flags(o: &Options) -> Vec<String> {
    let mut f = vec![
        "--remote-debugging-port=0".to_string(),
        "--no-first-run".into(),
        "--no-default-browser-check".into(),
        "--disable-background-networking".into(),
        "--disable-component-update".into(),
        "--disable-sync".into(),
        "--disable-default-apps".into(),
        "--disable-extensions".into(),
        "--disable-domain-reliability".into(),
        "--disable-client-side-phishing-detection".into(),
        "--disable-breakpad".into(),
        "--metrics-recording-only".into(),
        "--disable-features=Translate,OptimizationHints,MediaRouter,DialMediaRouteProvider,InterestFeedContentSuggestions,CalculateNativeWinOcclusion".into(),
        "--disable-quic".into(),
        "--no-proxy-server".into(),
        "--disable-backgrounding-occluded-windows".into(),
        "--disable-renderer-backgrounding".into(),
        "--disable-background-timer-throttling".into(),
        "--password-store=basic".into(),
        "--use-mock-keychain".into(),
        format!(
            "--host-resolver-rules=MAP *:80 127.0.0.1:{},MAP *:443 127.0.0.1:{},MAP * ~NOTFOUND,EXCLUDE localhost",
            o.http_port, o.tls_port
        ),
        format!("--ignore-certificate-errors-spki-list={}", o.spki),
        format!("--window-size={},{}", o.width, o.height),
    ];
    if !o.show {
        f.push("--headless=new".into());
    }
    // Chrome's sandbox refuses to start as root on Linux, which is how
    // containers run; everywhere else it stays on.
    if cfg!(target_os = "linux") && std::env::var("HOME").as_deref() == Ok("/root") {
        f.push("--no-sandbox".into());
    }
    f.extend(o.extra.iter().cloned());
    f
}

impl Chrome {
    pub fn launch(o: &Options) -> Result<Chrome, String> {
        let dir = fresh_dir()?;
        let flags = flags(o);
        let child = Command::new(&o.exe)
            .arg(format!("--user-data-dir={}", dir.display()))
            .args(&flags)
            .arg("about:blank")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("could not start {}: {e}", o.exe.display()))?;
        let mut chrome = Chrome {
            child,
            dir,
            port: 0,
            ws_path: String::new(),
            flags,
        };
        let file = chrome.dir.join("DevToolsActivePort");
        let end = Instant::now() + Duration::from_secs(40);
        while Instant::now() < end {
            if let Ok(Some(status)) = chrome.child.try_wait() {
                return Err(format!("Chrome exited at start ({status})"));
            }
            if let Ok(text) = std::fs::read_to_string(&file) {
                let mut lines = text.lines();
                if let (Some(port), Some(path)) = (lines.next(), lines.next()) {
                    if let Ok(port) = port.trim().parse() {
                        chrome.port = port;
                        chrome.ws_path = path.trim().to_string();
                        return Ok(chrome);
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err("Chrome did not open its DevTools port within 40 s".into())
    }

    /// Stops Chrome: a moment to exit on its own after `Browser.close`,
    /// then a kill, then the profile folder is removed.
    pub fn stop(&mut self) {
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end {
            if let Ok(Some(_)) = self.child.try_wait() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        for _ in 0..20 {
            if std::fs::remove_dir_all(&self.dir).is_ok() || !self.dir.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

impl Drop for Chrome {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
