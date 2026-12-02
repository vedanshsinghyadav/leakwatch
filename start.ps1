<#
.SYNOPSIS
    LeakWatch — Windows PowerShell Startup Script
    Starts the Git Secret Lifecycle & Zombie Exposure Auditor at :8001
#>
param(
    [switch]$Rebuild
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvDir = Join-Path $ScriptDir ".venv"
$FrontendDir = Join-Path $ScriptDir "frontend"
$DistIndex = Join-Path $FrontendDir "dist\index.html"
$Port = if ($env:LEAKWATCH_PORT) { $env:LEAKWATCH_PORT } else { "8001" }

Write-Host ""
Write-Host "  LeakWatch — Git Secret Lifecycle & Zombie Exposure Auditor"
Write-Host "  ----------------------------------------------------------"

# 1. Locate Python 3.10+
$PythonCmd = $null
foreach ($candidate in @("python", "python3", "py")) {
    $cmd = Get-Command $candidate -ErrorAction SilentlyContinue
    if ($cmd) {
        try {
            $ver = & $candidate -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
            if ($ver -match "^(\d+)\.(\d+)$") {
                $major = [int]$Matches[1]
                $minor = [int]$Matches[2]
                if ($major -gt 3 -or ($major -eq 3 -and $minor -ge 10)) {
                    $PythonCmd = $candidate
                    Write-Host "  [OK] Python $ver ($candidate)"
                    break
                }
            }
        } catch {}
    }
}
if (-not $PythonCmd) {
    Write-Error "Python 3.10+ not found. Please install Python 3.10+ and add it to PATH."
    exit 1
}

# 2. Check git binary
if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Write-Error "git not found. LeakWatch requires the git CLI."
    exit 1
}
Write-Host "  [OK] $(git --version)"

# 3. Create or reuse .venv
if (-not (Test-Path $VenvDir)) {
    Write-Host "  [..] Creating virtual environment at $VenvDir..."
    & $PythonCmd -m venv $VenvDir
}

$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
if (-not (Test-Path $VenvPython)) {
    Write-Error "Virtual environment python not found at $VenvPython"
    exit 1
}
Write-Host "  [OK] Using $VenvDir"

# 4. Install Python dependencies
$Stamp = Join-Path $VenvDir ".requirements.stamp"
$ReqFile = Join-Path $ScriptDir "requirements.txt"
$NeedsPip = $Rebuild -or (-not (Test-Path $Stamp)) -or ((Get-Item $ReqFile).LastWriteTime -gt (Get-Item $Stamp).LastWriteTime)
if ($NeedsPip) {
    Write-Host "  [..] Installing Python dependencies..."
    & $VenvPython -m pip install --quiet --upgrade pip
    & $VenvPython -m pip install --quiet -r $ReqFile
    New-Item -ItemType File -Path $Stamp -Force | Out-Null
    Write-Host "  [OK] Python dependencies up to date"
} else {
    Write-Host "  [OK] Python dependencies cached"
}

# 5. Build frontend SPA if missing or -Rebuild requested
if ($Rebuild -or (-not (Test-Path $DistIndex))) {
    if (-not (Get-Command npm.cmd -ErrorAction SilentlyContinue)) {
        Write-Error "npm not found. Please install Node.js 18+ to build the frontend."
        exit 1
    }
    Write-Host "  [..] Building React frontend..."
    Push-Location $FrontendDir
    try {
        if (-not (Test-Path (Join-Path $FrontendDir "node_modules")) -or $Rebuild) {
            & npm.cmd install --no-audit --no-fund
        }
        & npm.cmd run build
    } finally {
        Pop-Location
    }
    Write-Host "  [OK] Frontend built"
} else {
    Write-Host "  [OK] Frontend build cached"
}

# 6. Start Uvicorn
Write-Host ""
Write-Host "  Starting LeakWatch on http://127.0.0.1:$Port"
Write-Host "  Press Ctrl+C to stop."
Write-Host ""
& $VenvPython -m uvicorn backend.main:app --host 127.0.0.1 --port $Port
