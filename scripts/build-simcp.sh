#!/usr/bin/env bash
# Run from WSL. Stage only source in an isolated Windows directory for MSBuild.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
src=${SI_SRC:-$HOME/systeminformer}
if [[ -z "${SI_DEPS:-}" || -z "${VCVARS64:-}" || -z "${MSBUILD:-}" || -z "${VMT_BUILD_ROOT:-}" ]]; then
    echo "Set SI_DEPS, VCVARS64, MSBUILD and VMT_BUILD_ROOT before running this script." >&2
    exit 1
fi
mirror=$SI_DEPS
sdk=${WINDOWS_SDK_VERSION:-10.0.28000.0}
mkdir -p "$root/build"
work=$(mktemp -d "$VMT_BUILD_ROOT/vmt-si.XXXXXXXX")
echo "MSBuild staging directory: $work"
cleanup() {
    cd "$work"
    if [[ -d packages ]]; then cmd.exe /d /c rmdir packages >/dev/null || return; fi
    cd "$root"
    rm -rf -- "$work"
}
trap cleanup EXIT
(cd "$src" && tar cf - --exclude='*/obj' --exclude='*/bin' *.props *.targets *.sln phlib kphlib phnt tools/Directory.Build.props KSystemInformer/include tools/thirdparty tools/simcp tools/peview/peview.vcxproj SystemInformer build) > "$work/src.tar"
cd "$work"
tar.exe -xf src.tar
cp -r "$mirror/include" .
cmd.exe /d /c mklink /J packages "$(wslpath -w "$mirror/packages")"
cat > compile.cmd <<CMD
@echo off
cd /d "%~dp0"
call "$VCVARS64" $sdk
if errorlevel 1 exit /b 1
set "INCLUDE=%~dp0include;%INCLUDE%"
set "OPT=/p:Configuration=Release /p:Platform=x64 /p:WindowsTargetPlatformVersion=$sdk /p:SpectreMitigation=false /p:PreBuildEventUseInBuild=false /p:PostBuildEventUseInBuild=false /m:3 /v:minimal"
"$MSBUILD" tools\thirdparty\thirdparty.vcxproj %OPT%
if errorlevel 1 exit /b 1
"$MSBUILD" SystemInformer.sln /t:simcp %OPT%
exit /b %errorlevel%
CMD
sed -i 's/$/\r/' compile.cmd
cmd.exe /d /c compile.cmd
cp bin/Release64/simcp.exe "$root/build/"
