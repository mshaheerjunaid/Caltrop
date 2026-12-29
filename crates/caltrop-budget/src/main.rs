//! Byte budget for every Caltrop tier.
//!
//! Part one builds the raw cryptographic byte table from published sizes.
//! Part two adds labelled framing assumptions to estimate whether each tier's
//! first server flight fits QUIC's three-times amplification allowance and
//! TCP's ten-segment initial window. Every run writes a dated .txt and .csv
//! into data/benchmarks so no earlier result is ever overwritten.

use caltrop_params::{tier, Family, FamilySet, Tier, TierId, TIERS};
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

/// Framing assumptions for the wire estimate. None of these come from a
/// standard except the 1,200-byte Initial datagram floor (RFC 9000, Section
/// 14.1), the factor of three (RFC 9000, Section 8.1) and the ten-segment
/// initial window (RFC 6928); the rest are stated starting values.
#[derive(Clone, Debug)]
struct Assumptions {
    datagram: usize,
    packet_overhead: usize,
    client_hello_extra: usize,
    server_base_extra: usize,
    per_certificate_extra: usize,
    mtc_proof: usize,
    tcp_mss: usize,
    tcp_initial_segments: usize,
    tls_record_overhead: usize,
}

impl Default for Assumptions {
    fn default() -> Self {
        Assumptions {
            datagram: 1200,
            packet_overhead: 50,
            client_hello_extra: 300,
            server_base_extra: 200,
            per_certificate_extra: 350,
            mtc_proof: caltrop_params::MTC_PROOF_ESTIMATE,
            tcp_mss: 1460,
            tcp_initial_segments: 10,
            tls_record_overhead: 22,
        }
    }
}

struct Options {
    assumptions: Assumptions,
    out_dir: PathBuf,
    write_files: bool,
}

fn parse_args() -> Result<Options, String> {
    let mut a = Assumptions::default();
    let mut out_dir = PathBuf::from("data").join("benchmarks");
    let mut write_files = true;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if flag == "--no-write" {
            write_files = false;
            i += 1;
            continue;
        }
        if flag == "--help" || flag == "-h" {
            println!("{HELP}");
            std::process::exit(0);
        }
        let value = args
            .get(i + 1)
            .ok_or_else(|| format!("{flag} needs a value"))?;
        let num = || -> Result<usize, String> {
            value
                .parse::<usize>()
                .map_err(|_| format!("{flag} expects a whole number, got {value}"))
        };
        match flag {
            "--datagram" => a.datagram = num()?,
            "--packet-overhead" => a.packet_overhead = num()?,
            "--client-hello-extra" => a.client_hello_extra = num()?,
            "--server-base-extra" => a.server_base_extra = num()?,
            "--per-certificate-extra" => a.per_certificate_extra = num()?,
            "--mtc-proof" => a.mtc_proof = num()?,
            "--tcp-mss" => a.tcp_mss = num()?,
            "--tcp-initial-segments" => a.tcp_initial_segments = num()?,
            "--out" => out_dir = PathBuf::from(value),
            _ => return Err(format!("Unknown option {flag}\n\n{HELP}")),
        }
        i += 2;
    }
    if a.datagram <= a.packet_overhead {
        return Err("--datagram must be larger than --packet-overhead".into());
    }
    Ok(Options {
        assumptions: a,
        out_dir,
        write_files,
    })
}

const HELP: &str = "Usage: caltrop-budget [options]

  --datagram N               client Initial datagram size (default 1200)
  --packet-overhead N        QUIC header, AEAD tag and frame bytes per packet (default 50)
  --client-hello-extra N     ClientHello bytes outside the key shares (default 300)
  --server-base-extra N      ServerHello, extensions and Finished bytes (default 200)
  --per-certificate-extra N  X.509 or MTC fields outside keys and signatures (default 350)
  --mtc-proof N              landmark inclusion proof bytes (default 1640)
  --tcp-mss N                TCP segment payload (default 1460)
  --tcp-initial-segments N   TCP initial window in segments (default 10)
  --out DIR                  where dated results go (default data/benchmarks)
  --no-write                 print only";

struct WireRow {
    id: TierId,
    client_first_raw: usize,
    server_first_raw: usize,
    client_later_raw: usize,
    client_datagrams: usize,
    client_udp: usize,
    allowance: usize,
    server_handshake: usize,
    server_udp: usize,
    quic_one_rtt: bool,
    client_padding_needed: usize,
    tcp_server_bytes: usize,
    tcp_window: usize,
    tcp_one_rtt: bool,
}

fn wire_row(t: &Tier, a: &Assumptions) -> WireRow {
    let raw = t.raw_flights_with_proof(a.mtc_proof);
    let per_packet = a.datagram - a.packet_overhead;

    let client_crypto = raw.client_first + a.client_hello_extra;
    let client_datagrams = client_crypto.div_ceil(per_packet);
    let client_udp = client_datagrams * a.datagram;
    let allowance = 3 * client_udp;

    let server_handshake = raw.server_first
        + a.server_base_extra
        + t.auth.certificate_count() * a.per_certificate_extra;
    let server_packets = server_handshake.div_ceil(per_packet);
    let server_udp = server_handshake + server_packets * a.packet_overhead;
    let quic_one_rtt = server_udp <= allowance;
    let client_padding_needed = if quic_one_rtt {
        0
    } else {
        server_udp.div_ceil(3).next_multiple_of(a.datagram) - client_udp
    };

    let records = server_handshake.div_ceil(16_384);
    let tcp_server_bytes = server_handshake + records * a.tls_record_overhead;
    let tcp_window = a.tcp_mss * a.tcp_initial_segments;

    WireRow {
        id: t.id,
        client_first_raw: raw.client_first,
        server_first_raw: raw.server_first,
        client_later_raw: raw.client_later,
        client_datagrams,
        client_udp,
        allowance,
        server_handshake,
        server_udp,
        quic_one_rtt,
        client_padding_needed,
        tcp_server_bytes,
        tcp_window,
        tcp_one_rtt: tcp_server_bytes <= tcp_window,
    }
}

fn thousands(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn yes_no(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

/// The families whose break alone defeats at least one of the tier's
/// guarantees, or "none" when every single break leaves all of them intact.
fn single_break_summary(t: &Tier) -> String {
    let fatal: Vec<&str> = Family::ALL
        .iter()
        .filter(|f| !t.expected(FamilySet::from_families(&[**f])).all_hold())
        .map(|f| f.tag())
        .collect();
    if fatal.is_empty() {
        "none".to_string()
    } else {
        fatal.join(", ")
    }
}

/// Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn utc_stamp() -> (String, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let (y, mo, d) = civil_from_days(secs.div_euclid(86_400));
    let rem = secs.rem_euclid(86_400);
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    (
        format!("{y:04}{mo:02}{d:02}-{h:02}{mi:02}{s:02}Z"),
        format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02} UTC"),
    )
}

fn main() {
    let opts = match parse_args() {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("{msg}");
            std::process::exit(2);
        }
    };
    let a = &opts.assumptions;
    let (file_stamp, human_stamp) = utc_stamp();
    let mut txt = String::new();
    let mut csv = String::from(
        "tier,client_first_raw,server_first_raw,client_later_raw,client_datagrams,client_udp,\
         quic_allowance,server_handshake_est,server_udp_est,quic_one_rtt,client_padding_needed,\
         tcp_server_bytes_est,tcp_initial_window,tcp_one_rtt\n",
    );

    let _ = writeln!(txt, "Caltrop byte budget, run {human_stamp}");
    let _ = writeln!(txt);
    let _ = writeln!(txt, "Raw cryptographic bytes (published sizes, no framing)");
    let _ = writeln!(txt);
    let _ = writeln!(
        txt,
        "| Tier | Client first flight | Server first flight | Later client bytes | Key exchange families | Falls to a single break of |"
    );
    let _ = writeln!(txt, "|---|---|---|---|---|---|");
    for t in TIERS.iter() {
        let r = t.raw_flights_with_proof(a.mtc_proof);
        let _ = writeln!(
            txt,
            "| {} | {} | {} | {} | {} | {} |",
            t.id.label(),
            thousands(r.client_first),
            thousands(r.server_first),
            thousands(r.client_later),
            t.key_exchange_families().label(),
            single_break_summary(t)
        );
    }

    let _ = writeln!(txt);
    let _ = writeln!(txt, "Wire estimate under stated assumptions");
    let _ = writeln!(txt);
    let _ = writeln!(
        txt,
        "Assumptions: datagram {} B, packet overhead {} B, ClientHello extra {} B, server base {} B, \
         per-certificate fields {} B, MTC proof {} B, TCP {} x {} B.",
        a.datagram,
        a.packet_overhead,
        a.client_hello_extra,
        a.server_base_extra,
        a.per_certificate_extra,
        a.mtc_proof,
        a.tcp_initial_segments,
        a.tcp_mss
    );
    let _ = writeln!(txt);
    let _ = writeln!(
        txt,
        "| Tier | Client datagrams | Client UDP bytes | QUIC allowance (3x) | Server UDP bytes | One RTT on QUIC | Extra client padding to fit | Server bytes on TCP | One RTT on TCP (IW10) |"
    );
    let _ = writeln!(txt, "|---|---|---|---|---|---|---|---|---|");
    for t in TIERS.iter() {
        let w = wire_row(t, a);
        let _ = writeln!(
            txt,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            w.id.label(),
            w.client_datagrams,
            thousands(w.client_udp),
            thousands(w.allowance),
            thousands(w.server_udp),
            yes_no(w.quic_one_rtt),
            thousands(w.client_padding_needed),
            thousands(w.tcp_server_bytes),
            yes_no(w.tcp_one_rtt)
        );
        let _ = writeln!(
            csv,
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            w.id.label(),
            w.client_first_raw,
            w.server_first_raw,
            w.client_later_raw,
            w.client_datagrams,
            w.client_udp,
            w.allowance,
            w.server_handshake,
            w.server_udp,
            w.quic_one_rtt,
            w.client_padding_needed,
            w.tcp_server_bytes,
            w.tcp_window,
            w.tcp_one_rtt
        );
    }
    let _ = writeln!(txt);
    let flights = |id| tier(id).raw_flights_with_proof(a.mtc_proof);
    let (t0, t3) = (flights(TierId::T0), flights(TierId::T3));
    let _ = writeln!(
        txt,
        "Tier 3 versus Tier 0: {} more client bytes buy a server flight {} bytes {}.",
        thousands(t3.client_first - t0.client_first),
        thousands(t0.server_first.abs_diff(t3.server_first)),
        if t3.server_first < t0.server_first {
            "smaller"
        } else {
            "larger"
        }
    );

    print!("{txt}");

    if opts.write_files {
        if let Err(e) = fs::create_dir_all(&opts.out_dir) {
            eprintln!("Could not create {}: {e}", opts.out_dir.display());
            std::process::exit(1);
        }
        let base = opts.out_dir.join(format!("budget_{file_stamp}"));
        let txt_path = base.with_extension("txt");
        let csv_path = base.with_extension("csv");
        for (path, body) in [(&txt_path, &txt), (&csv_path, &csv)] {
            if path.exists() {
                eprintln!("Refusing to overwrite {}", path.display());
                std::process::exit(1);
            }
            if let Err(e) = fs::write(path, body) {
                eprintln!("Could not write {}: {e}", path.display());
                std::process::exit(1);
            }
        }
        eprintln!("Wrote {} and {}", txt_path.display(), csv_path.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_conversion() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_799), (2026, 12, 12));
    }

    #[test]
    fn thousands_separator() {
        assert_eq!(thousands(9978), "9,978");
        assert_eq!(thousands(15130), "15,130");
        assert_eq!(thousands(0), "0");
    }

    #[test]
    fn tier3_fits_one_quic_round_trip_under_defaults() {
        // At category 5 the landmark tier fits QUIC's allowance, but not
        // TCP's ten-segment initial window.
        let w = wire_row(tier(TierId::T3), &Assumptions::default());
        assert!(w.quic_one_rtt);
        assert!(!w.tcp_one_rtt);
    }

    #[test]
    fn tier4_client_flight_buys_its_own_allowance() {
        // Tier 4's 30 kB of key shares raise the anti-amplification limit
        // past everything the server has to send back.
        let w = wire_row(tier(TierId::T4), &Assumptions::default());
        assert!(w.quic_one_rtt);
        assert_eq!(w.client_padding_needed, 0);
    }

    #[test]
    fn only_the_landmark_tiers_survive_every_single_break() {
        for t in TIERS.iter() {
            let s = single_break_summary(t);
            match t.id {
                TierId::T3 | TierId::T4 => assert_eq!(s, "none", "{}", t.id),
                _ => assert_eq!(s, "LAT, LWE", "{}", t.id),
            }
        }
    }

    #[test]
    fn tier0_chain_overflows_quic_allowance_under_defaults() {
        let w = wire_row(tier(TierId::T0), &Assumptions::default());
        assert!(!w.quic_one_rtt);
        assert!(w.client_padding_needed > 0);
    }
}
