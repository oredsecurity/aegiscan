<#
.SYNOPSIS
    Cleanly removes AegiScan's optional HKCU Windows Explorer right-click menu entries.
#>
$ErrorActionPreference = "SilentlyContinue"

$keys = @(
    "HKCU:\Software\Classes\*\shell\AegiScanInspect",
    "HKCU:\Software\Classes\Directory\shell\AegiScanScan"
)

foreach ($k in $keys) {
    if (Test-Path -LiteralPath $k) {
        Remove-Item -LiteralPath $k -Recurse -Force
        Write-Host "[REMOVED] $k" -ForegroundColor Green
    } else {
        Write-Host "[SKIPPED] Not present: $k" -ForegroundColor Gray
    }
}

Write-Host "[OK] AegiScan Explorer right-click entries removed." -ForegroundColor Cyan
