@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
set PYTHONDONTWRITEBYTECODE=1
title SecurityScanner - install
set "PYEXE="
py -3 --version >nul 2>&1 && set "PYEXE=py -3"
if not defined PYEXE python --version >nul 2>&1 && set "PYEXE=python"
if not defined PYEXE python3 --version >nul 2>&1 && set "PYEXE=python3"
if not defined PYEXE goto NOPY
%PYEXE% "_setup_install.py"
set "RC=%ERRORLEVEL%"
echo.
if not "%RC%"=="0" echo [ERROR] Install failed (code %RC%). See the messages above and the log file.
pause
exit /b %RC%
:NOPY
echo.
echo [ERROR] Python was not found.
echo   1. Install Python 3.10 or newer (64-bit) from https://www.python.org/downloads/
echo   2. On the first install screen, check 'Add python.exe to PATH'
echo   3. Run install.bat again.
echo.
pause
exit /b 1
