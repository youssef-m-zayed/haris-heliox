@echo off
rem Haris ONE + Heliox v7.0 Voice App Launcher (free port, zero conflict)
setlocal
cd /d "%~dp0"
chcp 65001 >nul
where py >nul 2>nul && set "PY=py" || set "PY=python"
%PY% --version >nul 2>nul || (
  echo Python 3.10+ not found. Install from https://www.python.org/downloads/
  pause
  exit /b 1
)

set "HARIS_OLLAMA_MODEL=qwen3:8b"
echo Starting Haris + Heliox v7.0 Voice App (free loopback port)...
%PY% -m integrations.studio_app --workspace . --port 0 --backend auto --open-voice
pause
