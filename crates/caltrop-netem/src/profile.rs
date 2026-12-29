//! Network profiles: what one emulated access link looks like.
//!
//! The five named profiles are the study's own table. Each fixes a round
//! trip, its jitter, a loss model, a bandwidth cap per direction, a
//! drop-tail queue and the largest UDP payload the path carries. A sixth
//! profile, the line measured from Al-Khobar, is written by
//! `caltrop-netem probe` into a profile file and read back the same way, so
//! a measured path and a named one go through identical code.
//!
//! Loss and jitter apply to each direction on its own. A profile's loss
//! rate is the chance that one datagram in one direction is dropped, so a
//! round trip at 1% loses about 2% of exchanges. Jitter J keeps every round
//! trip within RTT ± J: each direction draws its delay evenly from
//! RTT/2 ± J/2.

use std::time::Duration;

/// IPv4 and UDP header bytes added to every datagram on the wire. Bandwidth
/// is charged for them, as a real link would.
pub const UDP_IPV4_OVERHEAD: usize = 28;

/// Largest UDP payload on a 1,500-byte Ethernet path over IPv4.
pub const DEFAULT_MTU: usize = 1500 - UDP_IPV4_OVERHEAD;

/// Smallest drop-tail queue a profile gets, so even a slow link can hold a
/// burst of about forty full datagrams.
pub const MIN_QUEUE: u64 = 64 * 1024;

/// Profile keys `all` expands to, in the study's order.
pub const STUDY_PROFILES: [&str; 5] = ["lab", "broadband", "mobile", "transcontinental", "lossy"];

/// How datagrams are lost.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Loss {
    None,
    /// Each datagram is dropped on its own with probability `rate`.
    Random {
        rate: f64,
    },
    /// A two-state Gilbert channel: in the bad state every datagram is lost,
    /// in the good state none is. The long-run loss is `rate` and a run of
    /// losses lasts `burst` datagrams on average.
    Bursty {
        rate: f64,
        burst: f64,
    },
}

impl Loss {
    pub fn rate(&self) -> f64 {
        match *self {
            Loss::None => 0.0,
            Loss::Random { rate } | Loss::Bursty { rate, .. } => rate,
        }
    }

    /// Transition probabilities of the Gilbert channel: `p` from good to
    /// bad, `r` from bad to good. The stationary share of the bad state is
    /// p / (p + r), which equals `rate`, and runs of the bad state last 1 / r
    /// datagrams on average.
    pub fn gilbert(rate: f64, burst: f64) -> (f64, f64) {
        let r = 1.0 / burst;
        let p = rate * r / (1.0 - rate);
        (p, r)
    }

    /// Plain description for tables, e.g. `4% in bursts of 3`.
    pub fn describe(&self) -> String {
        match *self {
            Loss::None => "none".into(),
            Loss::Random { rate } => format!("{}%", pct(rate)),
            Loss::Bursty { rate, burst } => format!("{}% in bursts of {}", pct(rate), trim(burst)),
        }
    }

    /// Machine form used in profile files and ledgers.
    pub fn to_field(&self) -> String {
        match *self {
            Loss::None => "none".into(),
            Loss::Random { rate } => format!("random {rate}"),
            Loss::Bursty { rate, burst } => format!("bursty {rate} {burst}"),
        }
    }

    pub fn from_field(s: &str) -> Result<Loss, String> {
        let f: Vec<&str> = s.split_whitespace().collect();
        let num = |t: &str| {
            t.parse::<f64>()
                .map_err(|_| format!("bad number in loss {s:?}"))
        };
        let loss = match f.as_slice() {
            ["none"] => Loss::None,
            ["random", r] => Loss::Random { rate: num(r)? },
            ["bursty", r, b] => Loss::Bursty {
                rate: num(r)?,
                burst: num(b)?,
            },
            _ => {
                return Err(format!(
                    "loss must be none, random RATE or bursty RATE BURST, not {s:?}"
                ))
            }
        };
        check_loss(&loss)?;
        Ok(loss)
    }
}

fn check_loss(l: &Loss) -> Result<(), String> {
    let rate = l.rate();
    if !(0.0..=0.5).contains(&rate) || rate.is_nan() {
        return Err("loss must be between 0% and 50%".into());
    }
    if let Loss::Bursty { burst, .. } = *l {
        if !(1.0..=100.0).contains(&burst) {
            return Err("a loss burst must average between 1 and 100 datagrams".into());
        }
    }
    Ok(())
}

fn pct(rate: f64) -> String {
    trim(rate * 100.0)
}

fn trim(v: f64) -> String {
    let s = format!("{v:.3}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    s.to_string()
}

/// One emulated link.
#[derive(Clone, Debug, PartialEq)]
pub struct Profile {
    /// Short identifier used in CSV columns and file names.
    pub key: String,
    /// Name shown in tables.
    pub name: String,
    /// Base round-trip propagation delay, split evenly between directions.
    pub rtt: Duration,
    /// Every round trip lands within `rtt ± jitter`.
    pub jitter: Duration,
    pub loss: Loss,
    /// Server-to-client rate in bits per second; zero means no cap.
    pub down_bps: u64,
    /// Client-to-server rate in bits per second; zero means no cap.
    pub up_bps: u64,
    /// Drop-tail queue per direction, in wire bytes.
    pub queue_bytes: u64,
    /// Largest UDP payload carried; bigger datagrams are dropped, as on a
    /// path that does not fragment.
    pub mtu: usize,
}

/// The bandwidth-delay product of a link, with [`MIN_QUEUE`] as a floor.
pub fn bdp_queue(bps: u64, rtt: Duration) -> u64 {
    let bdp = (bps as f64 * rtt.as_secs_f64() / 8.0).round() as u64;
    bdp.max(MIN_QUEUE)
}

fn ms(v: f64) -> Duration {
    Duration::from_secs_f64(v / 1000.0)
}

impl Profile {
    /// A link with the same rate both ways, a queue of one bandwidth-delay
    /// product and an ordinary MTU.
    fn even(key: &str, name: &str, rtt_ms: f64, jitter_ms: f64, loss: Loss, mbit: f64) -> Profile {
        let bps = (mbit * 1_000_000.0) as u64;
        let rtt = ms(rtt_ms);
        Profile {
            key: key.into(),
            name: name.into(),
            rtt,
            jitter: ms(jitter_ms),
            loss,
            down_bps: bps,
            up_bps: bps,
            queue_bytes: bdp_queue(bps, rtt),
            mtu: DEFAULT_MTU,
        }
    }

    /// A profile of the study, or `unshaped`, a link with no
    /// impairment at all that measures what the relay itself adds.
    pub fn named(key: &str) -> Option<Profile> {
        let p = match key {
            "lab" => Profile::even("lab", "Lab", 1.0, 0.0, Loss::None, 1000.0),
            "broadband" => Profile::even(
                "broadband",
                "Broadband",
                20.0,
                0.0,
                Loss::Random { rate: 0.001 },
                50.0,
            ),
            "mobile" => Profile::even(
                "mobile",
                "Mobile-like",
                60.0,
                20.0,
                Loss::Random { rate: 0.01 },
                10.0,
            ),
            "transcontinental" => Profile::even(
                "transcontinental",
                "Transcontinental",
                150.0,
                0.0,
                Loss::Random { rate: 0.005 },
                20.0,
            ),
            "lossy" => Profile::even(
                "lossy",
                "Lossy",
                100.0,
                0.0,
                Loss::Bursty {
                    rate: 0.04,
                    burst: 3.0,
                },
                5.0,
            ),
            "unshaped" => Profile {
                key: "unshaped".into(),
                name: "Unshaped".into(),
                rtt: Duration::ZERO,
                jitter: Duration::ZERO,
                loss: Loss::None,
                down_bps: 0,
                up_bps: 0,
                queue_bytes: 16 * 1024 * 1024,
                mtu: DEFAULT_MTU,
            },
            _ => return None,
        };
        Some(p)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.key.is_empty()
            || self.key.len() > 40
            || !self
                .key
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("a profile key is 1 to 40 lowercase letters, digits or hyphens".into());
        }
        if self.name.is_empty()
            || self.name.len() > 60
            || self.name.contains(['\t', '\n', ',', '"'])
        {
            return Err(
                "a profile name is 1 to 60 characters without tabs, commas or quotes".into(),
            );
        }
        if self.rtt > Duration::from_secs(10) {
            return Err("a round trip above 10 s is not a path this tool models".into());
        }
        if self.jitter > self.rtt {
            return Err("jitter cannot exceed the round trip, or a delay would go negative".into());
        }
        check_loss(&self.loss)?;
        for bps in [self.down_bps, self.up_bps] {
            if bps != 0 && !(64_000..=100_000_000_000).contains(&bps) {
                return Err("a rate is 0 (no cap) or between 0.064 and 100,000 Mbit/s".into());
            }
        }
        if !(576..=65_507).contains(&self.mtu) {
            return Err("the MTU is a UDP payload size between 576 and 65,507 bytes".into());
        }
        let one = (self.mtu + UDP_IPV4_OVERHEAD) as u64;
        if self.queue_bytes < one || self.queue_bytes > 1 << 30 {
            return Err("the queue must hold at least one full datagram and at most 1 GiB".into());
        }
        Ok(())
    }

    /// One line for a ledger entry.
    pub fn describe(&self) -> String {
        format!(
            "profile={} rtt_ms={} jitter_ms={} loss={} down_bps={} up_bps={} queue_bytes={} mtu={}",
            self.key,
            trim(self.rtt.as_secs_f64() * 1000.0),
            trim(self.jitter.as_secs_f64() * 1000.0),
            self.loss.to_field().replace(' ', ":"),
            self.down_bps,
            self.up_bps,
            self.queue_bytes,
            self.mtu
        )
    }

    /// One line for people, e.g. `Mobile-like: 60 ms ± 20 ms, 1% loss,
    /// 10 Mbit/s`.
    pub fn summary(&self) -> String {
        let mut s = format!(
            "{}: {} ms",
            self.name,
            trim(self.rtt.as_secs_f64() * 1000.0)
        );
        if !self.jitter.is_zero() {
            s.push_str(&format!(
                " ± {} ms",
                trim(self.jitter.as_secs_f64() * 1000.0)
            ));
        }
        match self.loss {
            Loss::None => s.push_str(", no loss, "),
            loss => s.push_str(&format!(", {} loss, ", loss.describe())),
        }
        s.push_str(&rate_text(self.down_bps, self.up_bps));
        s
    }

    /// The profile file format `caltrop-netem probe` writes.
    pub fn to_text(&self) -> String {
        format!(
            "caltrop-netem profile v1\nkey\t{}\nname\t{}\nrtt_ms\t{}\njitter_ms\t{}\nloss\t{}\ndown_bps\t{}\nup_bps\t{}\nqueue_bytes\t{}\nmtu\t{}\n",
            self.key,
            self.name,
            trim(self.rtt.as_secs_f64() * 1000.0),
            trim(self.jitter.as_secs_f64() * 1000.0),
            self.loss.to_field(),
            self.down_bps,
            self.up_bps,
            self.queue_bytes,
            self.mtu
        )
    }

    /// Reads a profile file. Lines starting with `#` are notes and ignored;
    /// every field must appear exactly once.
    pub fn from_text(text: &str) -> Result<Profile, String> {
        let mut lines = text
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.starts_with('#'));
        if lines.next() != Some("caltrop-netem profile v1") {
            return Err(
                "not a caltrop-netem profile (first line must be `caltrop-netem profile v1`)"
                    .into(),
            );
        }
        let mut fields: Vec<(String, String)> = Vec::new();
        for l in lines {
            let (k, v) = l
                .split_once('\t')
                .ok_or_else(|| format!("profile line without a tab: {l:?}"))?;
            if fields.iter().any(|(x, _)| x == k) {
                return Err(format!("profile field {k} appears twice"));
            }
            fields.push((k.to_string(), v.trim().to_string()));
        }
        let get = |k: &str| -> Result<&str, String> {
            fields
                .iter()
                .find(|(x, _)| x == k)
                .map(|(_, v)| v.as_str())
                .ok_or_else(|| format!("profile field {k} is missing"))
        };
        let float = |k: &str| -> Result<f64, String> {
            get(k)?
                .parse::<f64>()
                .ok()
                .filter(|v| v.is_finite() && *v >= 0.0)
                .ok_or_else(|| format!("profile field {k} is not a number"))
        };
        let int = |k: &str| -> Result<u64, String> {
            get(k)?
                .parse::<u64>()
                .map_err(|_| format!("profile field {k} is not a whole number"))
        };
        if fields.len() != 9 {
            return Err("a profile has exactly nine fields".into());
        }
        let p = Profile {
            key: get("key")?.to_string(),
            name: get("name")?.to_string(),
            rtt: ms(float("rtt_ms")?),
            jitter: ms(float("jitter_ms")?),
            loss: Loss::from_field(get("loss")?)?,
            down_bps: int("down_bps")?,
            up_bps: int("up_bps")?,
            queue_bytes: int("queue_bytes")?,
            mtu: int("mtu")? as usize,
        };
        p.validate()?;
        Ok(p)
    }
}

/// `10 Mbit/s`, or `38.4 Mbit/s down, 9.8 up` when the directions differ.
pub fn rate_text(down: u64, up: u64) -> String {
    let one = |b: u64| {
        if b == 0 {
            "no cap".to_string()
        } else if b >= 1_000_000_000 && b.is_multiple_of(1_000_000_000) {
            format!("{} Gbit/s", b / 1_000_000_000)
        } else {
            format!("{} Mbit/s", trim(b as f64 / 1e6))
        }
    };
    if down == up {
        one(down)
    } else {
        format!("{} down, {} up", one(down), one(up))
    }
}

/// Options that change a profile, shared by every tool that takes
/// `--profile`.
pub const OVERRIDE_HELP: &str = "  --rtt MS            round trip in milliseconds
  --jitter MS         each round trip within RTT ± this
  --loss PCT          loss per direction in percent
  --burst N           mean run of losses in datagrams (over 1 makes loss bursty)
  --rate MBIT         bandwidth both ways in Mbit/s (0 for no cap)
  --down MBIT         server-to-client bandwidth
  --up MBIT           client-to-server bandwidth
  --queue BYTES       drop-tail queue per direction (default one bandwidth-delay product)
  --mtu BYTES         largest UDP payload carried (default 1472)";

/// Flags [`Overrides::take`] understands.
pub const OVERRIDE_FLAGS: [&str; 9] = [
    "--rtt", "--jitter", "--loss", "--burst", "--rate", "--down", "--up", "--queue", "--mtu",
];

/// Changes collected from the command line, applied after the base
/// profile is known.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Overrides {
    pub rtt_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub loss_pct: Option<f64>,
    pub burst: Option<f64>,
    pub down_mbit: Option<f64>,
    pub up_mbit: Option<f64>,
    pub queue: Option<u64>,
    pub mtu: Option<usize>,
}

impl Overrides {
    pub fn is_empty(&self) -> bool {
        *self == Overrides::default()
    }

    /// Takes one flag and its value. Returns `Ok(false)` for a flag that is
    /// not an override, so callers can keep parsing their own options.
    pub fn take(&mut self, flag: &str, value: &str) -> Result<bool, String> {
        let num = || -> Result<f64, String> {
            value
                .parse::<f64>()
                .ok()
                .filter(|v| v.is_finite() && *v >= 0.0)
                .ok_or_else(|| format!("{flag} needs a number, not {value:?}"))
        };
        match flag {
            "--rtt" => self.rtt_ms = Some(num()?),
            "--jitter" => self.jitter_ms = Some(num()?),
            "--loss" => self.loss_pct = Some(num()?),
            "--burst" => self.burst = Some(num()?),
            "--rate" => {
                let v = num()?;
                self.down_mbit = Some(v);
                self.up_mbit = Some(v);
            }
            "--down" => self.down_mbit = Some(num()?),
            "--up" => self.up_mbit = Some(num()?),
            "--queue" => {
                self.queue = Some(
                    value
                        .parse()
                        .map_err(|_| format!("--queue needs a byte count, not {value:?}"))?,
                )
            }
            "--mtu" => {
                self.mtu = Some(
                    value
                        .parse()
                        .map_err(|_| format!("--mtu needs a byte count, not {value:?}"))?,
                )
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Applies the changes. A changed profile is renamed `custom`, since it
    /// is no longer the study's, and its queue follows the new bandwidth and
    /// round trip unless `--queue` set it.
    pub fn apply(&self, base: &Profile) -> Result<Profile, String> {
        if self.is_empty() {
            return Ok(base.clone());
        }
        let mut p = base.clone();
        if let Some(v) = self.rtt_ms {
            p.rtt = ms(v);
        }
        if let Some(v) = self.jitter_ms {
            p.jitter = ms(v);
        }
        let rate = self.loss_pct.map(|v| v / 100.0).unwrap_or(p.loss.rate());
        let burst = self.burst.or(match p.loss {
            Loss::Bursty { burst, .. } => Some(burst),
            _ => None,
        });
        p.loss = match (rate, burst) {
            (0.0, _) => Loss::None,
            (r, Some(b)) if b > 1.0 => Loss::Bursty { rate: r, burst: b },
            (r, _) => Loss::Random { rate: r },
        };
        if let Some(v) = self.down_mbit {
            p.down_bps = (v * 1e6) as u64;
        }
        if let Some(v) = self.up_mbit {
            p.up_bps = (v * 1e6) as u64;
        }
        p.queue_bytes = match self.queue {
            Some(q) => q,
            None => bdp_queue(p.down_bps.max(p.up_bps), p.rtt),
        };
        if let Some(m) = self.mtu {
            p.mtu = m;
        }
        p.key = "custom".into();
        p.name = format!("Custom from {}", base.name);
        p.validate()?;
        Ok(p)
    }
}

/// Resolves one `--profile` value: a profile name, or a profile file.
pub fn resolve(arg: &str) -> Result<Profile, String> {
    if let Some(p) = Profile::named(arg) {
        return Ok(p);
    }
    let path = std::path::Path::new(arg);
    if path.is_file() {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{arg}: {e}"))?;
        return Profile::from_text(&text).map_err(|e| format!("{arg}: {e}"));
    }
    Err(format!(
        "unknown profile {arg:?}: use {}, unshaped, all, or a profile file",
        STUDY_PROFILES.join(", ")
    ))
}

/// Resolves a comma-separated `--profile` list; `all` is the study's five.
pub fn resolve_list(list: &str) -> Result<Vec<Profile>, String> {
    let mut out: Vec<Profile> = Vec::new();
    for item in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let add: Vec<Profile> = if item == "all" {
            STUDY_PROFILES
                .iter()
                .map(|k| Profile::named(k).expect("a study profile"))
                .collect()
        } else {
            vec![resolve(item)?]
        };
        for p in add {
            if out.iter().any(|q| q.key == p.key) {
                return Err(format!("profile {} is listed twice", p.key));
            }
            out.push(p);
        }
    }
    if out.is_empty() {
        return Err("--profile needs at least one profile".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_study_profiles_match_the_table_and_are_valid() {
        let m = Profile::named("mobile").unwrap();
        assert_eq!(m.rtt, Duration::from_millis(60));
        assert_eq!(m.jitter, Duration::from_millis(20));
        assert_eq!(m.loss, Loss::Random { rate: 0.01 });
        assert_eq!((m.down_bps, m.up_bps), (10_000_000, 10_000_000));
        assert_eq!(m.queue_bytes, 75_000);
        let l = Profile::named("lossy").unwrap();
        assert_eq!(l.loss.rate(), 0.04);
        assert_eq!(l.queue_bytes, MIN_QUEUE);
        for k in STUDY_PROFILES.iter().chain(["unshaped"].iter()) {
            Profile::named(k).unwrap().validate().unwrap();
        }
        assert_eq!(resolve_list("all").unwrap().len(), 5);
        assert!(resolve_list("lab,lab").is_err());
        assert_eq!(
            Profile::named("transcontinental").unwrap().summary(),
            "Transcontinental: 150 ms, 0.5% loss, 20 Mbit/s"
        );
        assert_eq!(
            Profile::named("lab").unwrap().summary(),
            "Lab: 1 ms, no loss, 1 Gbit/s"
        );
    }

    #[test]
    fn the_gilbert_channel_has_the_asked_for_rate_and_burst() {
        let (p, r) = Loss::gilbert(0.04, 3.0);
        assert!((p / (p + r) - 0.04).abs() < 1e-12);
        assert!((1.0 / r - 3.0).abs() < 1e-12);
    }

    #[test]
    fn profile_files_round_trip_and_reject_damage() {
        let mut p = Profile::named("lossy").unwrap();
        p.key = "al-khobar".into();
        p.name = "Al-Khobar measured".into();
        p.down_bps = 38_400_000;
        let text = format!("# measured 2026-12-14\n{}", p.to_text());
        assert_eq!(Profile::from_text(&text).unwrap(), p);
        assert!(Profile::from_text(&text.replace("mtu\t1472", "mtu\t9")).is_err());
        assert!(Profile::from_text(&text.replace("key\tal-khobar\n", "")).is_err());
        assert!(Profile::from_text(&format!("{text}mtu\t1472\n")).is_err());
        assert!(Profile::from_text("hello").is_err());
    }

    #[test]
    fn overrides_make_a_custom_profile_with_a_matching_queue() {
        let mut o = Overrides::default();
        assert!(o.take("--rtt", "80").unwrap());
        assert!(o.take("--loss", "2").unwrap());
        assert!(o.take("--burst", "4").unwrap());
        assert!(o.take("--down", "40").unwrap());
        assert!(!o.take("--count", "3").unwrap());
        let p = o.apply(&Profile::named("broadband").unwrap()).unwrap();
        assert_eq!(p.key, "custom");
        assert_eq!(p.rtt, Duration::from_millis(80));
        assert_eq!(
            p.loss,
            Loss::Bursty {
                rate: 0.02,
                burst: 4.0
            }
        );
        assert_eq!(p.down_bps, 40_000_000);
        assert_eq!(p.up_bps, 50_000_000);
        assert_eq!(p.queue_bytes, 500_000);
        let mut bad = Overrides::default();
        bad.take("--jitter", "500").unwrap();
        assert!(bad.apply(&Profile::named("lab").unwrap()).is_err());
    }
}
