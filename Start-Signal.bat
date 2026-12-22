@echo off
cd /d "%~dp0"
rem Windows only shows its Security log to administrators: right-click this file and pick Run as administrator.
where py >nul 2>nul && (py -3 signal_desktop.py) || (python signal_desktop.py)
if errorlevel 1 echo Signal needs Python 3. Get it from https://www.python.org/downloads/ and try again.
pause
