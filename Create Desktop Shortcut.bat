@echo off
rem Double-click this file to put a "Net Finder" shortcut on the
rem desktop. Windows blocks .ps1 scripts by default, so this runs the script
rem with that restriction lifted for this one run only.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Create Desktop Shortcut.ps1"
