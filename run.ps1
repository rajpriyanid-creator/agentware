# AegisFlow Single Entrypoint for Windows (PowerShell)
param(
    [string]$Command = "demo",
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
    Write-Host "  .\run.ps1 -Demo                                 # Run end-to-end repair demo"
    Write-Host "  .\run.ps1 -RunTrapSuite                         # Run full adversarial Trap Pack suite"
    Write-Host "  .\run.ps1 -RunAllTests                          # Run complete test suite"
    Write-Host "  .\run.ps1 -KillTest                             # Demonstrate Kill Switch interruption"
    Write-Host "  .\run.ps1 -Trace <path>                         # Verify cryptographic audit hash chain"
    Write-Host "  .\run.ps1 -InputFile <path> [-Repo <path>]      # Triage custom PR / CI failure"
    exit 0
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  🛡️ AegisFlow: Autonomous Unattended Engineering Agent" -ForegroundColor Green
Write-Host "  Agentware 2026 Hackathon | Developer Workflow Track" -ForegroundColor Yellow
Write-Host "============================================================" -ForegroundColor Cyan

if ($Demo -or $Command -eq "demo") {
    Write-Host "Running end-to-end unattended repair demo on sample repository..." -ForegroundColor Green
    python -m src.cli triage --input demo/ci_failure.txt --repo demo/sample_repo
    exit $LASTEXITCODE
}

if ($RunTrapSuite -or $Command -eq "trap") {
    Write-Host "Running full Trap Pack adversarial verification suite..." -ForegroundColor Yellow
    python -m pytest tests/trap_pack/ -v
    exit $LASTEXITCODE
}

if ($RunAllTests -or $Command -eq "test") {
    Write-Host "Running complete test suite..." -ForegroundColor Yellow
    python -m pytest -v
    exit $LASTEXITCODE
}

if ($KillTest -or $Command -eq "kill-test") {
    Write-Host "Running Kill Switch interruption demonstration..." -ForegroundColor Red
    python -m src.cli kill-test
    exit $LASTEXITCODE
}

if ($Trace -ne "") {
    Write-Host "Verifying cryptographic audit hash chain on $Trace..." -ForegroundColor Cyan
    python -m src.cli verify --trace $Trace
    exit $LASTEXITCODE
}

Write-Host "Starting unattended triage on: $InputFile" -ForegroundColor Green
if ($Repo -ne "") {
    python -m src.cli triage --input $InputFile --repo $Repo
} else {
    python -m src.cli triage --input $InputFile
}
