@echo off
REM LoRa Mesh Scanner - PRIVACY MODE (recommended)
REM Node IDs redacted to DEV- pseudonyms
REM Text and payloads redacted
REM Use --map-file to export real IDs for your own controlled nodes later
cd /d "%~dp0"
python mesh_scan.py --traffic --detailed --privacy %*
pause
