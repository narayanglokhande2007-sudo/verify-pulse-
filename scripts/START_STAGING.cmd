@echo off
echo Starting VerifyPulse Isolated Stage 1 Staging Server...
echo Open in browser: http://127.0.0.1:4173/radar-lab-staging.html
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0dev_staging_server.ps1" -Port 4173
