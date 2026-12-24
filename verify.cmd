@echo off
cd /d "%~dp0"
py -3.12 run_demo.py --verify
if errorlevel 1 (pause & exit /b 1)
pause
