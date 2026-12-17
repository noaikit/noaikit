[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$Cli = (Join-Path $PSScriptRoot '..\vaultlock.exe'),
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
if (-not $Uninstall) {
    $Cli = (Resolve-Path -LiteralPath $Cli).ProviderPath
    if (-not (Test-Path -LiteralPath $Cli -PathType Leaf)) { throw 'Choose vaultlock.exe' }
}
foreach ($verb in 'Lock', 'Unlock') {
    $key = "HKCU:\Software\Classes\Directory\shell\VaultLock.$verb"
    if ($Uninstall) {
        if ((Test-Path -LiteralPath $key) -and $PSCmdlet.ShouldProcess($key, 'Remove')) {
            Remove-Item -LiteralPath $key -Recurse -Force
        }
        continue
    }
    # Invoke the CLI directly. Explorer supplies the selected directory as one argument.
    $command = '"{0}" {1} "%1" --pause' -f $Cli, $verb.ToLowerInvariant()
    if ($PSCmdlet.ShouldProcess($key, $command)) {
        New-Item -Path "$key\command" -Force | Out-Null
        Set-Item -LiteralPath $key -Value "$verb with VaultLock"
        Set-ItemProperty -LiteralPath $key -Name Icon -Value ('"{0}",0' -f $Cli)
        Set-Item -LiteralPath "$key\command" -Value $command
    }
}
