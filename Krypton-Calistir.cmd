@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0krypton-calistir.ps1" -Target "%~1"
set RESULT=%ERRORLEVEL%
pause
exit /b %RESULT%
