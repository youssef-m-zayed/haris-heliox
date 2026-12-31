@echo off
rem Haris ONE + Heliox v7.0 FULL - AI brain + guardian + Studio, all together.
rem Put this file inside the haris-heliox folder and double-click it.
setlocal
cd /d "%~dp0"
chcp 65001 >nul
where py >nul 2>nul && set "PY=py" || set "PY=python"
%PY% --version >nul 2>nul || (
  echo Python 3.10+ not found. Install from https://www.python.org/downloads/
  echo Tick: Add python.exe to PATH
  pause
  exit /b 1
)

rem Local AI brain: Ollama + qwen3:8b
set "HARIS_OLLAMA_MODEL=qwen3:8b"
where ollama >nul 2>nul || (
  echo Ollama not found. Install it from https://ollama.com/download
  echo Then run: ollama pull qwen3:8b
  pause
  exit /b 1
)
ollama list | findstr /i "qwen3:8b" >nul || (
  echo Downloading qwen3:8b - one time only...
  ollama pull qwen3:8b
)

echo === 1) Guardian daemon ===
%PY% -m cli.haris_cli up
echo.
echo === 2) Health check ===
%PY% -m cli.haris_cli heliox-doctor
echo.
echo === 3) Studio + Heliox console with Ollama brain ===
start "Haris Studio" %PY% -m cli.haris_cli studio --workspace . --backend ollama
timeout /t 3 >nul
start http://127.0.0.1:8787/heliox
start http://127.0.0.1:8787/
echo.
echo Studio is open in your browser. Talk to Haris here, or in Studio.
echo Type a goal in Arabic or English. Type exit to quit.
echo Examples:
echo   رتب ملفات المجلد حسب النوع
echo   دور على الملفات المكررة واحسب المساحة
echo   راجع وحلل المشروع وطلع تقرير TODOs
echo   اعمل ملخص يومي لملفات الشغل النهارده
echo.

:loop
set "GOAL="
set /p "GOAL=Haris> "
if /i "%GOAL%"=="exit" goto :done
if "%GOAL%"=="" goto :loop
%PY% -m cli.haris_cli do "%GOAL%" --workspace . --backend ollama
echo.
goto :loop

:done
echo Haris stopped. Studio window stays open until you close it.
pause
