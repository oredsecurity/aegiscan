<#
.SYNOPSIS
    Adds optional "Scan with AegiScan (Static, Read-Only)" entries to Windows Explorer's right-click menu.
    Installs strictly under HKCU (current user) — NO Administrator privileges required.
#>
[CmdletBinding()]
param(
    [string]$AegiScanExe = ""
)

$ErrorActionPreference = "Stop"

# Auto-locate aegiscan.exe relative to this script or on PATH
if (-not $AegiScanExe) {
    $candidates = @(
        (Join-Path $PSScriptRoot "aegiscan.exe"),
        (Join-Path (Split-Path $PSScriptRoot -Parent) "aegiscan.exe"),
        (Join-Path (Split-Path $PSScriptRoot -Parent) "dist\aegiscan\aegiscan.exe")
    )
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c) {
            $AegiScanExe = (Resolve-Path -LiteralPath $c).Path
            break
        }
    }
    if (-not $AegiScanExe) {
        $cmd = Get-Command "aegiscan.exe" -ErrorAction SilentlyContinue
        if ($cmd) { $AegiScanExe = $cmd.Source }
    }
}

if (-not $AegiScanExe -or -not (Test-Path -LiteralPath $AegiScanExe)) {
    Write-Error "Could not locate aegiscan.exe. Pass -AegiScanExe 'C:\Path\To\aegiscan.exe'."
    exit 1
}

$fileShellKey = "HKCU:\Software\Classes\*\shell\AegiScanInspect"
$fileCmdKey   = "$fileShellKey\command"
$dirShellKey  = "HKCU:\Software\Classes\Directory\shell\AegiScanScan"
$dirCmdKey    = "$dirShellKey\command"

New-Item -Path $fileCmdKey -Force | Out-Null
Set-ItemProperty -Path $fileShellKey -Name "(Default)" -Value "Inspect with AegiScan (Read-Only)"
Set-ItemProperty -Path $fileShellKey -Name "Icon" -Value "`"$AegiScanExe`",0"
$fileCommand = "powershell.exe -NoLogo -NoExit -Command `"& '$AegiScanExe' inspect '%1'`""
Set-ItemProperty -Path $fileCmdKey -Name "(Default)" -Value $fileCommand

New-Item -Path $dirCmdKey -Force | Out-Null
Set-ItemProperty -Path $dirShellKey -Name "(Default)" -Value "Scan Folder with AegiScan (Read-Only)"
Set-ItemProperty -Path $dirShellKey -Name "Icon" -Value "`"$AegiScanExe`",0"
$dirCommand = "powershell.exe -NoLogo -NoExit -Command `"& '$AegiScanExe' scan '%1'`""
Set-ItemProperty -Path $dirCmdKey -Name "(Default)" -Value $dirCommand

Write-Host "[OK] Added Windows Explorer right-click menu entries for AegiScan (HKCU, no admin required)." -ForegroundColor Cyan
Write-Host "     Binary: $AegiScanExe" -ForegroundColor Gray
Write-Host "     To remove later, run Remove-RightClick-Menu.ps1." -ForegroundColor Gray
