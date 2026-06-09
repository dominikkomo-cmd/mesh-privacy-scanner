@echo off
REM LoRa Mesh Scanner - AUTOPILOT mode
REM Runs continuously, auto privacy, auto logs with timestamp, auto map export.
REM Minimal output. Auto-restarts on errors. Good for background monitoring.
cd /d "%~dp0"
python mesh_scan.py --autopilot %*
pause
