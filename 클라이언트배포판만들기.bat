@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
set PYTHONDONTWRITEBYTECODE=1
title SecurityScanner - build CLIENT distribution
if not exist ".venv\Scripts\python.exe" goto NOVENV
echo   Builds the CLIENT-ONLY distribution for users who connect to the server.
".venv\Scripts\python.exe" "_build_dist.py" --client
set "RC=%ERRORLEVEL%"
echo.
if not "%RC%"=="0" echo [ERROR] Build failed (code %RC%). See the messages above and build\ log.
pause
exit /b %RC%
:NOVENV
echo [INFO] Not installed yet. Run install.bat first.
pause
exit /b 1
