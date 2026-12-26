@echo off
setlocal EnableExtensions DisableDelayedExpansion
if not "%~1"=="" exit /b 2
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -File "%~dp0Install.ps1" -Update
if errorlevel 1 (
  echo Installation failed. Run from trusted media as administrator.
  pause
  exit /b 1
)
pause
