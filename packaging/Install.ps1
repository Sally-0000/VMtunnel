#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param([switch]$Update)

$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell.' }
$base = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
if (-not $base) { throw 'Program Files is unavailable.' }
$dest = Join-Path $base 'VMtunnel'
$source = Join-Path $PSScriptRoot 'Guest'
$legacy = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'VMtunnel'
$operator = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$data = @('Notes','Samples','IdaReviews')

function Assert-PlainDirectory([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected a regular directory: $Path"
    }
}

# Explicit protected DACL. The operator can inspect the root, but the ACE
# does not propagate to binaries, configuration, private keys or scripts.
function New-DirectoryPolicy([switch]$DataOnly) {
    $rules = 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    if ($DataOnly) {
        # Create files/folders but never replace the data root itself.
        $rules += "(A;;0x1200af;;;$operator)(A;OICIIO;0x1301bf;;;$operator)"
    } else {
        $rules += "(A;;FRFX;;;$operator)"
    }
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetSecurityDescriptorSddlForm($rules)
    return $acl
}

function Set-DirectoryPolicy([string]$Path, [switch]$DataOnly) {
    $acl = New-DirectoryPolicy -DataOnly:$DataOnly
    Set-Acl -LiteralPath $Path -AclObject $acl
    $actual = Get-Acl -LiteralPath $Path
    # NTFS may add the auto-inherited flag even for protected ACLs.
    $aces = $actual.GetSecurityDescriptorSddlForm('Access') -replace '^D:[A-Z]*',''
    $expected = $acl.GetSecurityDescriptorSddlForm('Access') -replace '^D:[A-Z]*',''
    if (-not $actual.AreAccessRulesProtected -or $actual.Owner -ne $acl.Owner -or
        $aces -ne $expected) {
        throw "Access policy verification failed: $Path"
    }
}

Assert-PlainDirectory $base
Assert-PlainDirectory $source
$required = 'vmstart.exe','vmguest.exe','guest.json','Start.cmd','SI\SystemInformer.exe','SI\simcp.exe'
foreach ($file in $required) {
    if (-not (Test-Path -LiteralPath (Join-Path $source $file) -PathType Leaf)) { throw "Missing $file" }
}
foreach ($name in $data) {
    if (Test-Path -LiteralPath (Join-Path $source $name)) { throw "Unexpected data on installation media: $name" }
}
if (Test-Path -LiteralPath $dest) {
    throw "Existing installation at $dest. Stop it and move it to a protected backup before reinstalling."
}
if ((Test-Path -LiteralPath $legacy) -and -not $Update) {
    throw 'Legacy installation found. Use Update.cmd after retiring the old installation.'
}
if (Get-Process -Name vmstart,vmguest,simcp,SystemInformer -ErrorAction SilentlyContinue) {
    throw 'Close VMtunnel and System Informer before installing.'
}
# Never leave an old elevated logon task pointing to a user-writable path.
$service = New-Object -ComObject 'Schedule.Service'
$service.Connect()
$folder = $service.GetFolder('\')
foreach ($task in $folder.GetTasks(1)) {
    if ($task.Name -eq 'VMtunnel') { throw 'Remove the old VMtunnel logon task before installing.' }
}
$run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
if (Get-ItemProperty -LiteralPath $run -Name VMtunnel -ErrorAction SilentlyContinue) {
    throw 'Remove the legacy VMtunnel Run value before installing.'
}

# Never merge an untrusted old tree into the new installation.
$stage = Join-Path $base ('VMtunnel-stage-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage | Out-Null
Set-DirectoryPolicy $stage
& "$env:SystemRoot\System32\robocopy.exe" $source $stage /E /COPY:DT /DCOPY:T /XJ /R:1 /W:1
if ($LASTEXITCODE -ge 8) { throw "Copy failed. Inspect $stage" }
foreach ($file in $required) {
    if (-not (Test-Path -LiteralPath (Join-Path $stage $file) -PathType Leaf)) { throw "Copy incomplete: $file" }
}
foreach ($name in $data) {
    $path = Join-Path $stage $name
    New-Item -ItemType Directory -Path $path | Out-Null
    Set-DirectoryPolicy $path -DataOnly
}
[IO.Directory]::Move($stage, $dest)
Write-Host "Installed at $dest. Old files were not imported. Review data before restoring it."
Write-Host 'Run Start.cmd from the protected installation as administrator.'
exit 0
