//! Real QUIC connections over the loopback interface, one per tier, through
//! quinn with the Caltrop session in place of TLS.

use caltrop_core::ledger::Ledger;
use caltrop_core::params::TierId;
use caltrop_core::testing::TestPki;
use caltrop_core::Severity;
use caltrop_quic::field::{self, Limits};
use caltrop_quic::{client_config, endpoint, server_config, CaltropClientConfig};
use rand::SeedableRng;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SERVER: &str = "caltrop.test";

struct Rig {
    server_addr: SocketAddr,
    trust: Arc<caltrop_core::pki::TrustStore>,
    client: quinn::Endpoint,
    ledger: field::SharedLedger,
    _server: quinn::Endpoint,
}

fn rig(supported: &[TierId], limits: Limits) -> Rig {
    let mut rng = rand::rngs::StdRng::seed_from_u64(77);
    let pki = TestPki::generate(SERVER, 64, &mut rng);
    let (core, trust, _) = pki.into_server_config(supported);
    let server = endpoint("127.0.0.1:0".parse().unwrap(), Some(server_config(core))).unwrap();
    let server_addr = server.local_addr().unwrap();
    let ledger: field::SharedLedger = Arc::new(Mutex::new(Ledger::new()));
    tokio::spawn(field::serve(server.clone(), limits, ledger.clone()));
    let client = endpoint("127.0.0.1:0".parse().unwrap(), None).unwrap();
    Rig {
        server_addr,
        trust: Arc::new(trust),
        client,
        ledger,
        _server: server,
    }
}

fn offer(rig: &Rig, tiers: &[TierId], pin: Option<TierId>) -> quinn::ClientConfig {
    client_config(CaltropClientConfig {
        offered: tiers.to_vec(),
        pin,
        trust: rig.trust.clone(),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_tier_connects_and_moves_data_over_real_quic() {
    let rig = rig(&TierId::ALL, Limits::default());
    for t in TierId::ALL {
        let m = field::measure_once(
            &rig.client,
            offer(&rig, &[t], None),
            rig.server_addr,
            SERVER,
            50_000,
        )
        .await;
        assert!(m.ok, "{t}: {:?}", m.error);
        assert_eq!(m.tier, Some(t));
        assert!(
            m.key_confirmed,
            "{t}: the server's key confirmation never arrived"
        );
        assert!(m.rx_bytes > 50_000 && m.tx_bytes > 1_200, "{t}: {m:?}");
        println!(
            "{t}: connect {:.2} ms, first byte {:.2} ms, {} B sent in {} datagrams, {} B received",
            m.connect_ms, m.first_byte_ms, m.tx_bytes, m.tx_datagrams, m.rx_bytes
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_ends_export_the_same_keying_material() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(79);
    let pki = TestPki::generate(SERVER, 8, &mut rng);
    let trust = Arc::new(pki.trust.clone());
    let (core, _, _) = pki.into_server_config(&TierId::ALL);
    let server = endpoint("127.0.0.1:0".parse().unwrap(), Some(server_config(core))).unwrap();
    let addr = server.local_addr().unwrap();
    let client = endpoint("127.0.0.1:0".parse().unwrap(), None).unwrap();
    // One tier that signs and one that also authenticates with KEMs, whose
    // exporter secrets come from different branches of the key schedule.
    for t in [TierId::T0, TierId::T4] {
        let config = client_config(CaltropClientConfig {
            offered: vec![t],
            pin: None,
            trust: trust.clone(),
        });
        let connect = client.connect_with(config, addr, SERVER).unwrap();
        let accept = async { server.accept().await.unwrap().await };
        let (ours, theirs) = tokio::join!(connect, accept);
        let (ours, theirs) = (ours.unwrap(), theirs.unwrap());
        let export = |conn: &quinn::Connection, label: &[u8]| {
            let mut out = [0u8; 32];
            conn.export_keying_material(&mut out, label, b"context")
                .unwrap();
            out
        };
        let one = export(&ours, b"caltrop test one");
        assert_eq!(one, export(&theirs, b"caltrop test one"), "{t}");
        assert_ne!(one, export(&ours, b"caltrop test two"), "{t}");
        ours.close(0u32.into(), b"done");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pinned_client_refuses_a_server_that_only_speaks_a_weaker_tier() {
    // The server only speaks Tier 0, and a client pinned at Tier 3 leaves
    // Tier 0 out of its offer, so nothing completes and the reason comes back.
    let rig = rig(&[TierId::T0], Limits::default());
    let m = field::measure_once(
        &rig.client,
        offer(&rig, &[TierId::T3, TierId::T0], Some(TierId::T3)),
        rig.server_addr,
        SERVER,
        10,
    )
    .await;
    assert!(!m.ok);
    assert_eq!(m.severity, Some(Severity::Notice));
    let reason = m.error.unwrap_or_default();
    assert!(reason.contains("no tier in common"), "{reason}");
    // With nothing but weaker tiers to offer, the client sends no packet and
    // says why.
    let m = field::measure_once(
        &rig.client,
        offer(&rig, &[TierId::T0], Some(TierId::T3)),
        rig.server_addr,
        SERVER,
        10,
    )
    .await;
    assert!(!m.ok && m.tx_datagrams == 0);
    let reason = m.error.unwrap_or_default();
    assert!(reason.contains("no tier in common"), "{reason}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_wrong_trust_bundle_fails_closed() {
    let rig = rig(&[TierId::T3], Limits::default());
    let mut other_rng = rand::rngs::StdRng::seed_from_u64(78);
    let other = TestPki::generate(SERVER, 8, &mut other_rng);
    let cfg = client_config(CaltropClientConfig {
        offered: vec![TierId::T3],
        pin: None,
        trust: Arc::new(other.trust.clone()),
    });
    let m = field::measure_once(&rig.client, cfg, rig.server_addr, SERVER, 10).await;
    assert!(!m.ok);
    assert_eq!(m.severity, Some(Severity::Warning), "{:?}", m.error);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn always_retry_still_completes_and_the_ledger_records_it() {
    let rig = rig(
        &[TierId::T3],
        Limits {
            always_retry: true,
            ..Limits::default()
        },
    );
    let m = field::measure_once(
        &rig.client,
        offer(&rig, &[TierId::T3], None),
        rig.server_addr,
        SERVER,
        1000,
    )
    .await;
    assert!(m.ok, "{:?}", m.error);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let l = rig.ledger.lock().unwrap();
    assert!(l
        .entries()
        .iter()
        .any(|e| e.kind == "conn.accepted" && e.data.contains("tier=3")));
    // The server's own computing time is recorded beside the wall time, and
    // a Tier 3 handshake costs it some.
    let compute: f64 = l
        .entries()
        .iter()
        .find(|e| e.kind == "conn.accepted" && e.data.contains("tier=3"))
        .and_then(|e| e.data.split("compute_ms=").nth(1))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
        .expect("compute_ms recorded");
    assert!(compute > 0.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_tier4_handshakes_share_signatures_over_real_quic() {
    // One SQIsign-V signing slot and eight clients at once: the first
    // handshake signs alone, and those that arrive while it signs must share
    // the signatures that follow, each still completing and confirming keys.
    let mut rng = rand::rngs::StdRng::seed_from_u64(78);
    let pki = TestPki::generate(SERVER, 64, &mut rng);
    let (core, trust, _) = pki.into_server_config(&[TierId::T4]);
    let signer = caltrop_quic::batch_signer(1);
    let core = core.with_signer(signer.clone());
    let server = endpoint("127.0.0.1:0".parse().unwrap(), Some(server_config(core))).unwrap();
    let addr = server.local_addr().unwrap();
    let ledger: field::SharedLedger = Arc::new(Mutex::new(Ledger::new()));
    tokio::spawn(field::serve(server.clone(), Limits::default(), ledger));
    let client = endpoint("127.0.0.1:0".parse().unwrap(), None).unwrap();
    let trust = Arc::new(trust);
    let n = 8u64;
    let tasks: Vec<_> = (0..n)
        .map(|_| {
            let (client, trust) = (client.clone(), trust.clone());
            tokio::spawn(async move {
                let cfg = client_config(CaltropClientConfig {
                    offered: vec![TierId::T4],
                    pin: None,
                    trust,
                });
                field::measure_once(&client, cfg, addr, SERVER, 1_000).await
            })
        })
        .collect();
    for t in tasks {
        let m = t.await.unwrap();
        assert!(m.ok && m.key_confirmed, "{:?}", m.error);
        assert_eq!(m.tier, Some(TierId::T4));
    }
    let totals = signer.totals();
    assert_eq!(totals.handshakes, n);
    assert!(
        totals.signatures < n && totals.largest >= 2,
        "no batch formed: {totals:?}"
    );
    println!(
        "{n} Tier 4 handshakes, {} SQIsign-V signatures, largest batch {}",
        totals.signatures, totals.largest
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tls_baselines_connect_and_move_data_over_real_quic() {
    use caltrop_quic::baseline::{self, BaselinePki, Group};
    let pki = BaselinePki::generate(SERVER).unwrap();
    let tuning = caltrop_quic::Tuning::default();
    let server = endpoint(
        "127.0.0.1:0".parse().unwrap(),
        Some(pki.server_config(tuning).unwrap()),
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    let ledger: field::SharedLedger = Arc::new(Mutex::new(Ledger::new()));
    tokio::spawn(field::serve(
        server.clone(),
        Limits::default(),
        ledger.clone(),
    ));
    let client = endpoint("127.0.0.1:0".parse().unwrap(), None).unwrap();
    let mut sent = Vec::new();
    for g in Group::ALL {
        let cfg = baseline::client_config(&pki.root, g, tuning).unwrap();
        let m = field::measure_once(&client, cfg, addr, SERVER, 50_000).await;
        assert!(m.ok && m.key_confirmed, "{}: {:?}", g.name(), m.error);
        assert_eq!(m.tier, None);
        assert!(m.rx_bytes > 50_000);
        sent.push(m.tx_bytes);
    }
    // The hybrid's 1,216-byte key share does not fit into one 1,200-byte
    // datagram, so its ClientHello takes a second one.
    assert!(sent[0] > sent[1], "{sent:?}");
    // A client that trusts a different root refuses the server.
    let other = BaselinePki::generate(SERVER).unwrap();
    let cfg = baseline::client_config(&other.root, Group::X25519MlKem768, tuning).unwrap();
    let m = field::measure_once(&client, cfg, addr, SERVER, 1_000).await;
    assert!(!m.ok);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let l = ledger.lock().unwrap();
    assert!(l
        .entries()
        .iter()
        .any(|e| e.kind == "conn.accepted" && e.data.contains("tier=tls13")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handshake_through_the_emulator_pays_the_emulated_round_trips() {
    use caltrop_netem::{Emulator, Loss, Profile};
    let rig = rig(&[TierId::T0], Limits::default());
    let mut p = Profile::named("broadband").unwrap();
    p.key = "test".into();
    p.rtt = Duration::from_millis(40);
    p.loss = Loss::None;
    let emu = Emulator::start("127.0.0.1:0".parse().unwrap(), rig.server_addr, &p, 5).unwrap();
    let direct = field::measure_once(
        &rig.client,
        offer(&rig, &[TierId::T0], None),
        rig.server_addr,
        SERVER,
        4_096,
    )
    .await;
    let emulated = field::measure_once(
        &rig.client,
        offer(&rig, &[TierId::T0], None),
        emu.local_addr(),
        SERVER,
        4_096,
    )
    .await;
    assert!(
        direct.ok && emulated.ok,
        "{:?} {:?}",
        direct.error,
        emulated.error
    );
    // At least one emulated round trip to connect, and quinn sees the RTT.
    assert!(emulated.connect_ms >= 40.0, "{}", emulated.connect_ms);
    assert!(
        emulated.rtt_ms >= 39.0 && emulated.rtt_ms < 60.0,
        "{}",
        emulated.rtt_ms
    );
    assert!(emulated.connect_ms > direct.connect_ms + 30.0);
    emu.wait_idle(Duration::from_secs(1));
    let r = emu.report();
    assert!(r.up.counts.delivered >= emulated.tx_datagrams.saturating_sub(2));
    assert_eq!(r.drops(), 0);
}

/// A relay on the loopback interface that can stop forwarding everything one
/// client port sends, as the home line in the field campaign seems to have
/// done.
struct Relay {
    addr: SocketAddr,
    stuck: Arc<Mutex<Option<u16>>>,
}

impl Relay {
    async fn start(server: SocketAddr) -> Relay {
        let front = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = front.local_addr().unwrap();
        let stuck = Arc::new(Mutex::new(None));
        let blocked = stuck.clone();
        tokio::spawn(async move {
            let mut flows: HashMap<SocketAddr, Arc<tokio::net::UdpSocket>> = HashMap::new();
            let mut buf = vec![0u8; 2048];
            loop {
                // Windows reports a client port that has closed as an error here.
                let Ok((n, client)) = front.recv_from(&mut buf).await else {
                    continue;
                };
                if *blocked.lock().unwrap() == Some(client.port()) {
                    continue;
                }
                let back = match flows.get(&client) {
                    Some(s) => s.clone(),
                    None => {
                        let s = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
                        s.connect(server).await.unwrap();
                        let (up, down) = (s.clone(), front.clone());
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 2048];
                            loop {
                                if let Ok(n) = up.recv(&mut buf).await {
                                    let _ = down.send_to(&buf[..n], client).await;
                                }
                            }
                        });
                        flows.insert(client, s.clone());
                        s
                    }
                };
                let _ = back.send(&buf[..n]).await;
            }
        });
        Relay { addr, stuck }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_local_port_gets_past_a_stuck_flow() {
    let rig = rig(&[TierId::T3], Limits::default());
    let relay = Relay::start(rig.server_addr).await;
    let mut transport = caltrop_quic::transport_config();
    transport.max_idle_timeout(Some(Duration::from_secs(2).try_into().unwrap()));
    let mut config = offer(&rig, &[TierId::T3], None);
    config.transport_config(Arc::new(transport));
    let connect = || field::measure_once(&rig.client, config.clone(), relay.addr, SERVER, 100);

    let m = connect().await;
    assert!(m.ok && !m.timed_out, "{m:?}");
    let old = rig.client.local_addr().unwrap().port();
    *relay.stuck.lock().unwrap() = Some(old);
    for _ in 0..2 {
        let m = connect().await;
        assert!(!m.ok && m.timed_out, "the flow should stay stuck: {m:?}");
    }
    let new = caltrop_quic::change_port(&rig.client).unwrap().port();
    assert_ne!(old, new);
    let m = connect().await;
    assert!(m.ok && !m.timed_out, "{m:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshakes_survive_bursty_loss_without_stalling() {
    // From Tier 1 up, Caltrop's ServerHello spans fourteen Initial packets or
    // more. Without the quinn-proto change in vendor/PATCHES.md, losing one
    // of them on the Lossy profile leaves a handshake in every few dozen
    // stalled until the idle timeout, so eighty clean ones in a row would be
    // unlikely. A slow handshake after a burst of losses is fine; a handshake
    // that never finishes is not.
    use caltrop_netem::{Emulator, Profile};
    let rig = rig(&TierId::ALL, Limits::default());
    let lossy = Profile::named("lossy").unwrap();
    let emu = Emulator::start(
        "127.0.0.1:0".parse().unwrap(),
        rig.server_addr,
        &lossy,
        2026,
    )
    .unwrap();
    let mut slowest = 0.0f64;
    for t in [TierId::T1, TierId::T3] {
        for i in 0..40 {
            let m = field::measure_once(
                &rig.client,
                offer(&rig, &[t], None),
                emu.local_addr(),
                SERVER,
                1_000,
            )
            .await;
            assert!(
                m.ok,
                "{t} attempt {i} failed after {:.0} ms: {:?}",
                m.total_ms, m.error
            );
            assert!(
                m.connect_ms < 15_000.0,
                "{t} attempt {i} took {:.0} ms",
                m.connect_ms
            );
            slowest = slowest.max(m.connect_ms);
            emu.wait_idle(Duration::from_secs(2));
        }
    }
    let r = emu.report();
    assert!(
        r.up.counts.drop_loss + r.down.counts.drop_loss > 50,
        "{r:?}"
    );
    println!(
        "80 handshakes over the Lossy profile, slowest {slowest:.0} ms, {} datagrams dropped",
        r.drops()
    );
}
