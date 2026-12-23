@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "SRC=%~dp0Guest"
set "DEST=%~1"
if not defined DEST set "DEST=%LOCALAPPDATA%\VMtunnel"

if not exist "%SRC%\vmstart.exe" goto :bad_source
if not exist "%SRC%\vmguest.exe" goto :bad_source
if not exist "%SRC%\SI\SystemInformer.exe.settings.json" goto :bad_source
if not exist "%DEST%\guest.json" goto :not_installed
if not exist "%DEST%\SI\SystemInformer.exe" goto :not_installed

net session >nul 2>&1
if errorlevel 1 goto :elevate

echo Updating "%DEST%" from "%SRC%"...
taskkill /F /IM vmguest.exe >nul 2>&1
taskkill /F /IM simcp.exe >nul 2>&1
taskkill /F /IM SystemInformer.exe >nul 2>&1
ping -n 2 127.0.0.1 >nul

tasklist /FI "IMAGENAME eq vmguest.exe" /NH 2>nul | find /I "vmguest.exe" >nul
if not errorlevel 1 goto :still_running
tasklist /FI "IMAGENAME eq simcp.exe" /NH 2>nul | find /I "simcp.exe" >nul
if not errorlevel 1 goto :still_running
tasklist /FI "IMAGENAME eq SystemInformer.exe" /NH 2>nul | find /I "SystemInformer.exe" >nul
if not errorlevel 1 goto :still_running

robocopy "%SRC%" "%DEST%" /E /COPY:DT /R:1 /W:1 /XJ /XF "SystemInformer.exe.settings.json" >nul
if errorlevel 8 goto :copy_failed

set "VMT_SRC=%SRC%\SI\SystemInformer.exe.settings.json"
set "VMT_DST=%DEST%\SI\SystemInformer.exe.settings.json"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; if (-not (Test-Path -LiteralPath $env:VMT_DST -PathType Leaf)) { Copy-Item -LiteralPath $env:VMT_SRC -Destination $env:VMT_DST -Force; Write-Output 'Copied AgentTools settings'; exit 0 }; $src=Get-Content -LiteralPath $env:VMT_SRC -Raw -Encoding UTF8 | ConvertFrom-Json; $dst=Get-Content -LiteralPath $env:VMT_DST -Raw -Encoding UTF8 | ConvertFrom-Json; $base=@('KsiEnable','AgentTools.Enabled','AgentTools.ConfirmConnections','AgentTools.AllowSandboxedClients'); $count=0; foreach ($p in $src.PSObject.Properties) { if ($base -contains $p.Name -or $p.Name -match '^AgentTools\.Tools\.[^.]+\.Access$') { $existing=$dst.PSObject.Properties[$p.Name]; if ($existing) { $existing.Value=$p.Value } else { $dst | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value }; if ($p.Name -match '^AgentTools\.Tools\.') { $count++ } } }; if ($count -eq 0) { throw 'source has no AgentTools access entries' }; [System.IO.File]::WriteAllText($env:VMT_DST, ($dst | ConvertTo-Json -Depth 10), (New-Object System.Text.UTF8Encoding($false))); Write-Output ('Merged ' + $count + ' AgentTools access entries; preserved Confirm and other settings')"
if errorlevel 1 goto :merge_failed

if exist "%DEST%\StartHidden.vbs" del /F /Q "%DEST%\StartHidden.vbs" >nul 2>&1
if exist "%DEST%\Runs" rmdir /S /Q "%DEST%\Runs" >nul 2>&1

echo Update copied. Starting the new SYSTEM stack...
call "%DEST%\Start.cmd"
if errorlevel 1 goto :start_failed
echo Update complete.
exit /b 0

:elevate
echo Administrator approval is required to stop the old SYSTEM processes and update "%DEST%".
set "VMT_UPDATE_SELF=%~f0"
set "VMT_UPDATE_DEST=%DEST%"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$q=[char]34; $arg='/d /s /c ' + $q + $q + $env:VMT_UPDATE_SELF + $q + ' ' + $q + $env:VMT_UPDATE_DEST + $q + $q; try { $p=Start-Process -FilePath 'cmd.exe' -Verb RunAs -PassThru -Wait -ArgumentList $arg -ErrorAction Stop; exit $p.ExitCode } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 123 }"
if not errorlevel 1 exit /b 0
if errorlevel 123 goto :elevation_failed
exit /b 1

:bad_source
echo Update source is incomplete. Run Update.cmd from the root of the full VMtunnel ISO.
goto :fail

:not_installed
echo No existing installation found at "%DEST%". Run Install.cmd for a first-time install.
goto :fail

:still_running
echo Could not stop vmguest.exe, simcp.exe, or SystemInformer.exe. Close them manually and run Update.cmd again.
goto :fail

:copy_failed
echo File copy failed. Nothing was started; check permissions and retry.
goto :fail

:merge_failed
echo System Informer settings merge failed. The new files were copied, but Start.cmd was not run. Fix the error above and rerun Update.cmd.
goto :fail

:start_failed
echo Update copied, but Start.cmd failed. See "%DEST%\vmstart.log".
goto :fail

:elevation_failed
echo Administrator approval was cancelled or failed. Right-click Update.cmd and choose "Run as administrator".
goto :fail

:fail
pause
exit /b 1
