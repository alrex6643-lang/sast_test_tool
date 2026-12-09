@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
set PYTHONDONTWRITEBYTECODE=1
title SecurityScanner - build FULL distribution (server + client)
if not exist ".venv\Scripts\python.exe" goto NOVENV
echo   Builds the FULL distribution: server + client + client installer (one product).
echo   Step 2 tidies stray copies (name-1, name (1), .bak) into backup\ before the quality gate.
".venv\Scripts\python.exe" "_build_dist.py" --all
set "RC=%ERRORLEVEL%"
echo.
if "%RC%"=="0" goto DONE
echo [ERROR] Build failed (code %RC%). The reason is in the [오류] lines above.
echo         Summary : build\빌드_오류.txt     Full log : build\빌드로그.txt
echo         Code 5 = quality gate. If G12 names a file that is not part of the product,
echo         move that file out of this folder and run this batch again.
:DONE
pause
exit /b %RC%
:NOVENV
echo [INFO] Not installed yet. Run install.bat first.
pause
exit /b 1
