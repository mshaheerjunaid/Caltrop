@echo off
rem Release build of the whole workspace.
cd /d "%~dp0\..\.."
cargo build --release --workspace
pause
