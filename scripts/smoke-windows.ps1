# Interactive. Run in a Windows terminal with WebView2 installed.
[CmdletBinding()]
param(
    [string]$Cli = (Join-Path $PSScriptRoot '..\bin\noaikit.exe'),
    [string]$Desktop = (Join-Path $PSScriptRoot '..\bin\desktop\NoAIKit.exe'),
    [switch]$TestRegistration
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Run this smoke test on Windows.' }
$Cli = (Resolve-Path -LiteralPath $Cli).ProviderPath
$Desktop = (Resolve-Path -LiteralPath $Desktop).ProviderPath
if ($Cli -eq $Desktop) { throw 'Keep CLI and desktop builds in separate directories.' }
$installer = Join-Path $PSScriptRoot '..\installers\install-explorer.ps1'
& $installer -Cli $Cli -WhatIf
& $installer -Uninstall -WhatIf

# Only exercise live HKCU registration on request and with both names unused.
if ($TestRegistration) {
    $shell = 'HKCU:\Software\Classes\Directory\shell'
    $keys = @("$shell\NoAIKit.Lock", "$shell\NoAIKit.Unlock")
    foreach ($key in $keys) {
        if (Test-Path -LiteralPath $key) { throw "Existing registration at $key. Use a clean test account." }
    }
    try {
        & $installer -Cli $Cli
        foreach ($verb in 'Lock', 'Unlock') {
            $key = "$shell\NoAIKit.$verb"
            $expected = '"{0}" {1} "%1" --pause' -f $Cli, $verb.ToLowerInvariant()
            if ((Get-Item -LiteralPath "$key\command").GetValue('') -cne $expected) {
                throw "Unexpected Explorer command for $verb"
            }
        }
    } finally {
        & $installer -Uninstall
    }
    foreach ($key in $keys) {
        if (Test-Path -LiteralPath $key) { throw "Explorer cleanup failed for $key" }
    }
}

$root = Join-Path ([IO.Path]::GetTempPath()) ("NoAIKit smoke " + [guid]::NewGuid())
New-Item -ItemType Directory -Path $root | Out-Null
try {
    $note = Join-Path $root 'sample file.txt'
    $meta = Join-Path $root '.noaikit'
    [IO.File]::WriteAllText($note, [guid]::NewGuid().ToString())
    $before = (Get-FileHash -LiteralPath $note -Algorithm SHA256).Hash
    Write-Host 'Choose a throwaway password for lock and use it again for verify and desktop unlock.'
    & $Cli lock $root
    if ($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath $note) -or !(Test-Path -LiteralPath $meta)) {
        throw 'CLI lock failed.'
    }
    & $Cli verify $root
    if ($LASTEXITCODE -ne 0) { throw 'CLI verify failed.' }

    $app = Start-Process -FilePath $Desktop -PassThru
    Write-Host "In the desktop app choose this folder and unlock with Automatically relock set to Off:"
    Write-Host $root
    Read-Host 'Choose Quit NoAIKit from the tray after unlocking, then press Enter' | Out-Null
    if (!$app.WaitForExit(10000) -or $app.ExitCode -ne 0) { throw 'Desktop did not quit cleanly.' }
    if ((Test-Path -LiteralPath $meta) -or @(Get-ChildItem -LiteralPath $root -Filter '*.nklock' -Force).Count) {
        throw 'Desktop did not complete a permanent unlock.'
    }
    if ((Get-FileHash -LiteralPath $note -Algorithm SHA256).Hash -ne $before) {
        throw 'Restored contents differ.'
    }
    Write-Host 'CLI lock, verify and desktop restore passed.'
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
