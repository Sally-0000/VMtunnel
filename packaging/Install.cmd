@echo off
setlocal
set "dest=%LOCALAPPDATA%\VMtunnel"
if exist "%dest%" (
  echo Already exists: "%dest%"
  echo Keep your Notes. Rename that directory before reinstalling.
  pause
  exit /b 1
)
robocopy "%~dp0Guest" "%dest%" /E /COPY:DT /R:1 /W:1 /XJ
if errorlevel 8 (
  echo Copy failed. Check the local directory before retrying.
  pause
  exit /b 1
)
echo Installed in "%dest%". Approve the UAC prompt once to enable silent SYSTEM auto-start on later logins.
call "%dest%\Start.cmd"
