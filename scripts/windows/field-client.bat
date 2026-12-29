@echo off
rem Measures every tier, and the TLS 1.3 baseline when the server runs
rem one, against a Caltrop server and writes a CSV and a sealed ledger
rem under data\field. Name the place you measure from. Example:
rem   field-client.bat --server 203.0.113.10:4433 --bundle trust.bundle --count 1000 --vantage "Your City"
cd /d "%~dp0\..\.."
cargo run --release -p caltrop-quic --bin caltrop-client -- %*
pause
