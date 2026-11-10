@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
set PYTHONDONTWRITEBYTECODE=1
title SecurityScanner - build FULL distribution (server + client)
if not exist ".venv\Scripts\python.exe" goto NOVENV
echo   Builds the FULL distribution: server + client + client installer (one product).
".venv\Scripts\python.exe" "_build_dist.py" --all
set "RC=%ERRORLEVEL%"
echo.
if not "%RC%"=="0" echo [ERROR] Build failed (code %RC%). See the messages above and build\ log.
pause
exit /b %RC%
:NOVENV
echo [INFO] Not installed yet. Run install.bat first.
pause
exit /b 1
