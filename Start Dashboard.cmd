@echo off
cd /d "%~dp0"
set "PYTHON=%~dp0..\ai-agent-runtime-guard\.tools\python311\python.exe"
if not exist "%PYTHON%" (
  echo Python 3.11 runtime is missing. See README.md.
  pause
  exit /b 1
)
echo Dashboard: http://127.0.0.1:8794
start "" "http://127.0.0.1:8794"
"%PYTHON%" launch.py serve
if errorlevel 1 pause
