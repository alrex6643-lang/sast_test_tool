@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
set PYTHONDONTWRITEBYTECODE=1
title SecurityScanner client
if exist ".venv\Scripts\pythonw.exe" start "" ".venv\Scripts\pythonw.exe" "run.py" && exit /b 0
if exist ".venv\Scripts\python.exe" start "" ".venv\Scripts\python.exe" "run.py" && exit /b 0
echo [INFO] First run - installing the Python environment (a few minutes)...
set "PYEXE="
py -3 --version >nul 2>&1 && set "PYEXE=py -3"
if not defined PYEXE python --version >nul 2>&1 && set "PYEXE=python"
if not defined PYEXE python3 --version >nul 2>&1 && set "PYEXE=python3"
if not defined PYEXE goto NOPY
%PYEXE% "_setup_install.py"
if exist ".venv\Scripts\pythonw.exe" start "" ".venv\Scripts\pythonw.exe" "run.py" && exit /b 0
echo [ERROR] Environment install failed. See the install log (setup log txt) and run install.bat.
pause
exit /b 1
:NOPY
echo [ERROR] Python was not found. Install Python 3.10+ (64-bit, 'Add python.exe to PATH') and run again.
pause
exit /b 1
