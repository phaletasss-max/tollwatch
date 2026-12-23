@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0soc_l1\agent\windows_https.ps1" -Action off %*
pause
