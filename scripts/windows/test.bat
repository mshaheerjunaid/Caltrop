@echo off
rem Builds everything and runs every test.
cd /d "%~dp0\..\.."
cargo test --workspace
pause
