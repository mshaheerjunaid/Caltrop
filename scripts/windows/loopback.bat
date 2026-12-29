@echo off
rem Runs the server and the client on this machine, as a quick check that
rem every tier connects over real QUIC before measuring over the internet.
cd /d "%~dp0\..\.."
cargo build --release -p caltrop-quic --bins || goto :fail
start "Caltrop server" cmd /k target\release\caltrop-server.exe --listen 127.0.0.1:4433 --bundle-out target\loopback.bundle --ledger-dir data\loopback
timeout /t 6 /nobreak >nul
target\release\caltrop-client.exe --server 127.0.0.1:4433 --bundle target\loopback.bundle --count 10 --vantage "loopback" --out data\loopback
echo.
echo Close the server window (Ctrl-C) to seal its ledger.
pause
exit /b 0
:fail
echo Build failed.
pause
exit /b 1
