@echo off
rem Relays UDP through one emulated network profile, for any QUIC client
rem and server. Point the client at the relay instead of the server.
rem Example, a field server on this machine seen over the Mobile-like link:
rem   netem-relay.bat --listen 127.0.0.1:5533 --forward 127.0.0.1:4433 --profile mobile
rem Profiles: lab, broadband, mobile, transcontinental, lossy, unshaped, or
rem a profile file from netem-probe.bat. Ctrl-C stops it.
cd /d "%~dp0\..\.."
cargo run --release -p caltrop-netem -- relay %*
pause
