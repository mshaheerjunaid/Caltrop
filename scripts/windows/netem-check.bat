@echo off
rem Checks the link emulator against its own settings on this machine:
rem round trip, jitter, loss, bandwidth each way and the MTU, for every
rem profile of the study, then seals the table in data\netem. Run it
rem once on the machine that will run the experiments, with other heavy
rem programs closed. Takes about a minute and a half.
cd /d "%~dp0\..\.."
cargo run --release -p caltrop-netem -- check %*
pause
