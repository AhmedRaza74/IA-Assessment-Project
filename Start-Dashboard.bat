@echo off
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
  echo Project Python environment was not found in .venv\Scripts.
  echo Make sure this file is inside the IA Final Project folder.
  pause
  exit /b 1
)

echo Starting the IA Security Assessment dashboard...
echo A server command window will stay open while you use the dashboard.
echo.
start "IA Dashboard Server" /D "%~dp0" cmd /k ".venv\Scripts\python.exe .\app.py"
timeout /t 3 /nobreak >nul
start "" "http://127.0.0.1:5000/"

echo.
echo The dashboard was opened in your browser.
echo Keep the IA Dashboard Server window open. Close it with Ctrl+C when finished.
pause
