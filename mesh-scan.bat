@echo off
REM LoRa Mesh Scanner launcher
cd /d "%~dp0"
python mesh_scan.py %*
pause
