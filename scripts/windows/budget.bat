@echo off
rem Prints the byte budget and saves a dated copy in data\benchmarks.
cd /d "%~dp0\..\.."
cargo run --release -p caltrop-budget -- %*
pause
