@echo off
rem Haris ONE + Heliox v7.0 Voice App Launcher (1-click desktop window + mic)
setlocal
cd /d "%~dp0"
chcp 65001 >nul
where py >nul 2>nul && set "PY=py" || set "PY=python"
%PY% --version >nul 2>nul || (
  echo Python 3.10+ not found. Install from https://www.python.org/downloads/
  pause
  exit /b 1
)

for /f %%K in ('%PY% -c "import secrets; print(secrets.token_hex(16))"') do set "HARIS_OPERATOR_KEY=%%K"
set "HARIS_OLLAMA_MODEL=qwen3:8b"

echo Starting Haris + Heliox v7.0 Voice Studio on http://127.0.0.1:8787/heliox ...
start "Haris Voice Studio" /min %PY% -m cli.haris_cli studio --workspace . --backend auto
timeout /t 2 >nul

set "EDGE=C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
if not exist "%EDGE%" set "EDGE=C:\Program Files\Microsoft\Edge\Application\msedge.exe"
if exist "%EDGE%" (
  start "" "%EDGE%" --app="http://127.0.0.1:8787/heliox#key=%HARIS_OPERATOR_KEY%"
) else (
  start "" "http://127.0.0.1:8787/heliox#key=%HARIS_OPERATOR_KEY%"
)
echo Voice App opened. Keep this launcher or the minimized Studio window open while speaking.
