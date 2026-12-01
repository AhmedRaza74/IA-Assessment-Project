@echo off
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
  echo Project Python environment was not found in .venv\Scripts.
  echo Make sure this file is inside the IA Final Project folder.
  pause
  exit /b 1
)

.venv\Scripts\python.exe .\overview.py
echo.
pause
