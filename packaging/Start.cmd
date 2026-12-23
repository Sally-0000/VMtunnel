@echo off
setlocal
cd /d "%~dp0"
if not exist "%~dp0ida.json" (
  "%~dp0vmstart.exe" --configure-ida
  if errorlevel 1 (
    echo IDAPython setup was not completed. VMtunnel will still start.
  )
)
"%~dp0vmstart.exe" --port COM1
if errorlevel 1 (
  echo VMtunnel start failed. See "%~dp0vmstart.log".
  pause
)
