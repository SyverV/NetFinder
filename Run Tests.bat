@echo off
rem Runs the automated tests. They do not touch the network settings.
cd /d "%~dp0"
python -m unittest discover -s tests -t .
pause
