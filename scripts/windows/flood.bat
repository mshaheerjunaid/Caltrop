@echo off
rem Floods a loopback server with handshakes that never finish and measures a
rem legitimate client meanwhile, for TLS 1.3, Tier 3 and Tier 4 (see flood.ps1).
cd /d "%~dp0\..\.."
cargo build --release -p caltrop-quic --bins || goto :end
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0flood.ps1" %*
:end
pause
