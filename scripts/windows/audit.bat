@echo off
rem Supply-chain checks: known vulnerabilities, licences and banned crates.
rem Installs cargo-audit and cargo-deny on first use (a few minutes).
cd /d "%~dp0\..\.."
where cargo-audit >nul 2>nul || cargo install --locked cargo-audit --version 0.23.0
where cargo-deny >nul 2>nul || cargo install --locked cargo-deny --version 0.22.3
cargo audit --deny warnings
cargo deny check
pause
