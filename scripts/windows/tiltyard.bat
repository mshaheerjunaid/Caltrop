@echo off
rem Opens Tiltyard, the Caltrop control room, in an app-style Edge window.
rem It listens on 127.0.0.1 only and needs the session address it opens with.
cd /d "%~dp0\..\.."
cargo run --release -p tiltyard -- %*
pause
