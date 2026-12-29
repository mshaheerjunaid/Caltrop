@echo off
rem Generates the ProVerif models, runs them and compares every result.
cd /d "%~dp0\..\.."
python proverif\generate.py
if errorlevel 1 goto end
python proverif\run.py %*
:end
pause
