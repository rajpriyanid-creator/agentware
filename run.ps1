# AegisFlow Single Entrypoint for Windows (PowerShell)
param(
    [Parameter(Position = 0)]
    [string]$Command = "demo",
    [Parameter(Position = 1)]
    [string]$TargetArg = "",
    [string]$InputFile = "demo/ci_failure.txt",
    [string]$Repo = "demo/sample_repo",
    [string]$Trace = "",
    [switch]$Demo,
    [switch]$RunTrapSuite,
    [switch]$RunAllTests,
    [switch]$KillTest,
    [switch]$Help
)

if ($Help) {
    Write-Host "AegisFlow: Autonomous Unattended Engineering Agent" -ForegroundColor Cyan
    Write-Host "Usage:"
    Write-Host "  .\run.ps1                                       # Run default end-to-end repair demo"
    Write-Host "  .\run.ps1 demo    (or -Demo)                    # Run end-to-end repair demo"
    Write-Host "  .\run.ps1 test    (or -RunAllTests)             # Run complete test suite"
    Write-Host "  .\run.ps1 trap    (or -RunTrapSuite)            # Run full adversarial Trap Pack suite"
    Write-Host "  .\run.ps1 kill-test (or -KillTest)              # Demonstrate Kill Switch interruption"
    Write-Host "  .\run.ps1 verify <trace> (or -Trace <path>)     # Verify cryptographic audit hash chain"
    Write-Host "  .\run.ps1 -InputFile <path> [-Repo <path>]      # Triage custom PR / CI failure"
    exit 0
}

# Auto-create and bootstrap .venv with pinned requirements
$VenvPython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPython)) {
    Write-Host "Creating virtual environment in .venv..." -ForegroundColor Cyan
    python -m venv .venv
    & $VenvPython -m pip install -q -r requirements.txt
} else {
    & $VenvPython -c "import rich, pydantic, requests, pytest, bs4, dotenv" 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Installing pinned requirements into .venv..." -ForegroundColor Cyan
        & $VenvPython -m pip install -q -r requirements.txt
    }
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  🛡️ AegisFlow: Autonomous Unattended Engineering Agent" -ForegroundColor Green
Write-Host "  Agentware 2026 Hackathon | Developer Workflow Track" -ForegroundColor Yellow
Write-Host "============================================================" -ForegroundColor Cyan

if ($RunTrapSuite -or $Command -eq "trap") {
    Write-Host "Running full Trap Pack adversarial verification suite..." -ForegroundColor Yellow
    & $VenvPython -m pytest tests/trap_pack/ -v
    exit $LASTEXITCODE
}

if ($RunAllTests -or $Command -eq "test") {
    Write-Host "Running complete test suite..." -ForegroundColor Yellow
    & $VenvPython -m pytest -v
    exit $LASTEXITCODE
}

if ($KillTest -or $Command -eq "kill-test") {
    Write-Host "Running Kill Switch interruption demonstration..." -ForegroundColor Red
    & $VenvPython -m src.cli kill-test
    exit $LASTEXITCODE
}

if ($Trace -ne "" -or $Command -eq "verify") {
    $VerifyPath = if ($Trace -ne "") { $Trace } else { $TargetArg }
    if ($VerifyPath -eq "") {
        Write-Host "Error: please provide trace path, e.g. .\run.ps1 verify traces/samples/ci_failure_fix.jsonl" -ForegroundColor Red
        exit 1
    }
    Write-Host "Verifying cryptographic audit hash chain on $VerifyPath..." -ForegroundColor Cyan
    & $VenvPython -m src.cli verify --trace $VerifyPath
    exit $LASTEXITCODE
}

if ($Demo -or $Command -eq "demo") {
    Write-Host "Running end-to-end unattended repair demo on sample repository..." -ForegroundColor Green
    & $VenvPython -m src.cli triage --input demo/ci_failure.txt --repo demo/sample_repo
    exit $LASTEXITCODE
}

$ResolvedInput = if ($InputFile -ne "demo/ci_failure.txt") { $InputFile } else { $Command }
Write-Host "Starting unattended triage on: $ResolvedInput" -ForegroundColor Green
if ($Repo -ne "" -and $InputFile -ne "demo/ci_failure.txt") {
    & $VenvPython -m src.cli triage --input $ResolvedInput --repo $Repo
} else {
    & $VenvPython -m src.cli triage --input $ResolvedInput
}
