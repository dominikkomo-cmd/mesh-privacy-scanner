@echo off
REM LoRa Mesh Traffic Scanner - continuous live view
cd /d "%~dp0"
python mesh_scan.py --traffic %*
pause
