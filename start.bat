@echo off
setlocal
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  echo Node.js 24 or later is required.
  pause
  exit /b 1
)
start "MoyanTools Local" /min node server.js
timeout /t 2 >nul
start "" "http://127.0.0.1:4177/"
