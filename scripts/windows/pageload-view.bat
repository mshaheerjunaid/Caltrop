@echo off
rem Opens a visible Chrome window that loads a recorded site over one tier
rem and one network profile, to browse by hand and watch. Example:
rem   pageload-view.bat --archive data\archives\corpus-20261214-101500Z.archive --tier 4 --profile mobile
rem Press Ctrl-C in this window to finish and see the handshakes it made.
cd /d "%~dp0\..\.."
cargo run --release -p caltrop-pageload -- view %*
pause
