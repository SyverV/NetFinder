@echo off
rem Starts Net Finder without a console window.
cd /d "%~dp0"
where pythonw >nul 2>nul
if errorlevel 1 (
  echo Python was not found on this PC.
  echo Install Python 3.11 or newer from python.org, then run this file again.
  pause
  exit /b 1
)
start "" pythonw -m net_finder
