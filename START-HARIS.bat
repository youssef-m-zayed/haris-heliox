@echo off
rem Haris ONE - Windows one-click start: guardian demo + health check.
rem Requires Python 3.10+ from https://www.python.org/downloads/ (tick "Add python.exe to PATH").
setlocal
cd /d "%~dp0"
where py >nul 2>nul && set "PY=py" || set "PY=python"
%PY% --version >nul 2>nul || (
  echo Python 3.10+ not found. Install it from https://www.python.org/downloads/
  echo During setup tick: Add python.exe to PATH
  pause
  exit /b 1
)
echo === Haris ONE guardian demo ===
%PY% examples\guardian_demo.py || goto :fail
echo.
echo === Health check ===
%PY% cli\haris_cli.py doctor
echo.
echo Next: %PY% cli\haris_cli.py agent "scan workspace and summarize python files" --dry-run
pause
exit /b 0
:fail
echo Demo failed - copy the error above and open an issue:
echo https://github.com/youssef-m-zayed/haris-heliox/issues
pause
exit /b 1
