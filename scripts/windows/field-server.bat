@echo off
rem Starts the Caltrop field-test server on UDP 4433 with every tier, and
rem the TLS 1.3 baseline on UDP 4443 (--baseline-listen off turns it off).
rem It writes trust.bundle for clients, which also carries the baseline's
rem root, and seals its ledger on Ctrl-C.
rem Tier 4 handshakes that find the signer busy share one signature;
rem --batch-signers N sets how many sign at once (0 turns batching off).
rem Windows Firewall may ask to allow UDP for this program the first time.
cd /d "%~dp0\..\.."
cargo run --release -p caltrop-quic --bin caltrop-server -- %*
pause
