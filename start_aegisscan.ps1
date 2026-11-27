# AegiScan by ORED Security (https://oredsecurity.com)
# Local Triage Console Launcher — strictly loopback (127.0.0.1), read-only, offline by default

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$PythonExe = Join-Path $ProjectRoot ".venv\Scripts\python.exe"

if (-not (Test-Path $PythonExe)) {
    Write-Error "Virtual environment not found at $PythonExe. Run 'uv venv --python 3.12 .venv' and install dependencies first."
    exit 1
}

Write-Host "Starting AegiScan by ORED Security (oredsecurity.com) at http://127.0.0.1:8765 ..." -ForegroundColor Cyan
& $PythonExe -m aegisscan.cli ui --port 8765
