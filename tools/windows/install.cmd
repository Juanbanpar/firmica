@echo off
setlocal
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0handler.ps1" -Action Install
set "EXITCODE=%ERRORLEVEL%"
if not "%EXITCODE%"=="0" (
  echo.
  echo Firmica setup failed with exit code %EXITCODE%.
  pause
  exit /b %EXITCODE%
)
start "" "%~dp0firmica.exe"
exit /b 0
