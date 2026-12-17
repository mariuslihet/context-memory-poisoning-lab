@echo off
cd /d "%~dp0"
echo Dashboard: http://127.0.0.1:8794
start "" "http://127.0.0.1:8794"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0run.ps1" serve
if errorlevel 1 pause
