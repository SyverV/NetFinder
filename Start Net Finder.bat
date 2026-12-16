@echo off
rem Starts Net Finder without a console window.
rem If Python is missing, offers to install it first (tools\ensure_python.ps1).
cd /d "%~dp0"
set "PYFILE=%TEMP%\netfinder_python.txt"
del "%PYFILE%" >nul 2>nul
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\ensure_python.ps1" -OutFile "%PYFILE%"
set "PYW="
if exist "%PYFILE%" set /p PYW=<"%PYFILE%"
del "%PYFILE%" >nul 2>nul
if not defined PYW (
  pause
  exit /b 1
)
start "" "%PYW%" -m net_finder
