@echo off
rem Measures your own line into a network profile, the sixth one.
rem First start the echo on the field-test server (Linux), from the
rem repository there:  cargo run --release -p caltrop-netem -- echo
rem and open UDP port 4434 in its firewall. Then, on the line to measure:
rem   netem-probe.bat --server 203.0.113.10:4434
rem The profile, raw samples and a sealed ledger go to data\profiles.
cd /d "%~dp0\..\.."
cargo run --release -p caltrop-netem -- probe %*
pause
