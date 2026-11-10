@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
set PYTHONDONTWRITEBYTECODE=1
title SecurityScanner SERVER - http://localhost:8443/
echo ==================================================================
echo   [SOLIDEOS] Security Scanner SERVER
echo   1) checks the Python environment (installs on first run)
echo   2) starts the server on port 8443
echo   3) opens your browser (first run: admin password setup page)
echo   Close this window to stop the server.
echo ==================================================================
if exist ".venv\Scripts\python.exe" goto RUN
echo [INFO] First run - installing the Python environment (a few minutes)...
set "PYEXE="
py -3 --version >nul 2>&1 && set "PYEXE=py -3"
if not defined PYEXE python --version >nul 2>&1 && set "PYEXE=python"
if not defined PYEXE python3 --version >nul 2>&1 && set "PYEXE=python3"
if not defined PYEXE goto NOPY
%PYEXE% "_setup_install.py"
if not exist ".venv\Scripts\python.exe" goto INSTFAIL
:RUN
".venv\Scripts\python.exe" "run.py" --server --host 0.0.0.0 --port 8443 --open
if not "%ERRORLEVEL%"=="0" (
  echo.
  echo [ERROR] The server stopped with code %ERRORLEVEL%. See data_server\logs for details.
  echo         If port 8443 is already in use, close the other program and run this file again.
)
pause
exit /b 0
:NOPY
echo.
echo [ERROR] Python was not found.
echo   1. Install Python 3.10 or newer (64-bit) from https://www.python.org/downloads/
echo   2. On the first install screen, check 'Add python.exe to PATH'
echo   3. Run this file again.
pause
exit /b 1
:INSTFAIL
echo.
echo [ERROR] Environment install failed. See the install log (setup log txt) and run install.bat.
pause
exit /b 1
