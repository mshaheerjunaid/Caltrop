@echo off
rem Records the sites in scripts\pageloads\sites.txt into an archive in
rem data\archives, through Google Chrome over the real internet, then
rem checks that every site replays from the archive alone. Example with a
rem list of your own:
rem   pageload-record.bat --sites my-sites.txt --name corpus
cd /d "%~dp0\..\.."
cargo run --release -p caltrop-pageload -- record --sites scripts\pageloads\sites.txt %*
pause
