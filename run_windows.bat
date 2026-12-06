@echo off
title PhishLens
cd /d "%~dp0"

if exist ".venv\Scripts\python.exe" goto run

echo ============================================================
echo  PhishLens - first run: preparing the environment
echo  (this needs an internet connection and takes 2-5 minutes)
echo ============================================================
echo.
echo [1/3] Creating virtual environment...
python -m venv .venv
if exist ".venv\Scripts\python.exe" goto install
py -3 -m venv .venv
if exist ".venv\Scripts\python.exe" goto install
echo.
echo ERROR: Python 3.10 or newer was not found.
echo Install it from https://www.python.org/downloads/
echo and TICK the box "Add python.exe to PATH" during installation.
echo.
pause
exit /b 1

:install
echo [2/3] Installing dependencies...
".venv\Scripts\python.exe" -m pip install --upgrade pip
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
  echo.
  echo ERROR: could not install the dependencies. Check the internet connection
  echo and run this file again.
  pause
  exit /b 1
)

:run
echo [3/3] Starting PhishLens on http://127.0.0.1:5000
echo.
echo  The browser opens automatically in a few seconds.
echo  KEEP THIS WINDOW OPEN - it is the server. Press Ctrl+C to stop.
echo.
start "" cmd /c "timeout /t 8 >nul & start http://127.0.0.1:5000"
".venv\Scripts\python.exe" app.py
pause
