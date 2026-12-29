@echo off
rem Times every algorithm and every tier, and counts how many handshakes a
rem server completes per second, for Tier 4 with batch signing as well.
rem Saves a dated report, summary CSV, samples CSV and sealed ledger in
rem data\benchmarks. Close other heavy programs first. Options:
rem --iterations N --warmup N --windows N --connections N
rem --only algorithms, handshakes or capacity
cd /d "%~dp0\..\.."
cargo run --release -p caltrop-bench -- %*
pause
