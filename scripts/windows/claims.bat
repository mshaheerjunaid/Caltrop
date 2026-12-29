@echo off
rem Runs every test behind a claim in the paper, in release mode, and keeps
rem the full output as a dated log in data\benchmarks.
cd /d "%~dp0\..\.."
if not exist data\benchmarks mkdir data\benchmarks
for /f "delims=" %%t in ('powershell -NoProfile -Command "(Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss') + 'Z'"') do set STAMP=%%t
set LOG=data\benchmarks\claims_%STAMP%.log
echo Running the claim tests in release mode; the output goes to %LOG%
cargo test --workspace --release --locked --no-fail-fast -- --nocapture > "%LOG%" 2>&1
if errorlevel 1 (
  echo Some tests FAILED. Read %LOG% before using any result.
) else (
  echo Every test passed.
)
findstr /C:"scenarios," /C:"test result" "%LOG%"
pause
