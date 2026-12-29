@echo off
rem Checks that a ledger file has not been edited since it was sealed.
rem   verify-ledger.bat data\field\RUN.ledger [--key HEX]
cd /d "%~dp0\..\.."
cargo run --release -p caltrop-quic --bin caltrop-ledger -- %*
pause
