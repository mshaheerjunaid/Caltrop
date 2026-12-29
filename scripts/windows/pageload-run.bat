@echo off
rem Loads every recorded site in Chrome over every tier, the TLS 1.3
rem baseline and every network profile, ten counted loads each in a
rem shuffled order, and seals the results in data\pageloads. Example:
rem   pageload-run.bat --archive data\archives\corpus-20261214-101500Z.archive --screenshots
rem Close other programs first; the replay server shares this machine.
cd /d "%~dp0\..\.."
cargo run --release -p caltrop-pageload -- run %*
pause
