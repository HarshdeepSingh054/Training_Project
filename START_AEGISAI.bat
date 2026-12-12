
@echo off
title AegisAI V2 - Dashboard Launcher

echo.
echo ==========================================
echo       AEGISAI V2 DASHBOARD STARTUP
echo ==========================================
echo.

REM Move to project directory
cd /d "%~dp0"

REM Check virtual environment
if not exist ".venv\Scripts\python.exe" (
    echo ERROR: Virtual environment not found!
    echo Please check the .venv folder.
    pause
    exit /b 1
)

echo [1/3] Virtual environment verified.

echo [2/3] Starting AegisAI backend server...

REM Open dashboard automatically after startup
start "" cmd /c "timeout /t 3 /nobreak >nul & start http://127.0.0.1:5000"

echo [3/3] Launching dashboard application...
echo.
echo Dashboard: http://127.0.0.1:5000
echo.
echo Press CTRL+C to stop the server.
echo ==========================================

REM Run application using project virtual environment
".venv\Scripts\python.exe" main.py

echo.
echo AegisAI server has stopped.
pause
