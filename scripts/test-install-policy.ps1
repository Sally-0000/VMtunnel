# Read and test the policy builder only. No elevation, installation or filesystem ACL changes.
$ErrorActionPreference = 'Stop'
$path = Join-Path $PSScriptRoot '..\packaging\Install.ps1'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw $errors[0] }
$fn = $ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'New-DirectoryPolicy'}, $true)
if (-not $fn) { throw 'Policy builder missing' }
. ([scriptblock]::Create($fn.Extent.Text))
$operator = 'S-1-5-21-100-200-300-1001'
foreach ($dataOnly in $false,$true) {
    $acl = New-DirectoryPolicy -DataOnly:$dataOnly
    $sid = [Security.Principal.SecurityIdentifier]
    if ($acl.GetOwner($sid).Value -ne 'S-1-5-32-544' -or -not $acl.AreAccessRulesProtected) {
        throw 'Expected protected administrator-owned directory'
    }
    $rules = @($acl.GetAccessRules($true,$true,$sid))
    $expectedCount = if ($dataOnly) { 4 } else { 3 }
    if ($rules.Count -ne $expectedCount) { throw 'Unexpected rule count' }
    foreach ($ace in $rules) {
        $id = $ace.IdentityReference.Value
        if ($ace.AccessControlType -ne 'Allow') { throw 'Unexpected rule type' }
        if ($id -in 'S-1-5-18','S-1-5-32-544') {
            if ($ace.FileSystemRights -ne 'FullControl' -or [int]$ace.InheritanceFlags -ne 3) { throw 'Invalid privileged rule' }
        } elseif ($id -ne $operator) { throw 'Unexpected principal' }
        elseif ($ace.InheritanceFlags -eq 'None') {
            $expected = if ($dataOnly) { 0x1200af } else { 0x1200a9 }
            if ([int]$ace.FileSystemRights -ne $expected) { throw 'Invalid directory rights' }
        } elseif (-not $dataOnly -or $ace.PropagationFlags -ne 'InheritOnly' -or [int]$ace.FileSystemRights -ne 0x1301bf) {
            throw 'Unsafe inherited permission'
        }
    }
}
Write-Output 'PASS: protected application and data policies'
