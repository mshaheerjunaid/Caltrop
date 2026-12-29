@echo off
rem Measures every tier and the TLS 1.3 baseline over every network
rem profile of the study, with the server inside this program, so no
rem second machine or trust bundle is needed. Results and a sealed ledger
rem go to data\emulated. Example with more connections per cell:
rem   emulated.bat --count 200
rem Add your measured line with --profile all,data\profiles\FILE.profile
cd /d "%~dp0\..\.."
cargo run --release -p caltrop-quic --bin caltrop-client -- --local --profile all %*
pause
