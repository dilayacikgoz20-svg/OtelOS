@echo off
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (set "PYTHON=python") else (set "PYTHON=py")
echo Tarayicida http://127.0.0.1:5000 adresini acin.
%PYTHON% backend\app.py
pause
