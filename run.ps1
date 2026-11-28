# AegisFlow Single Entrypoint for Windows (PowerShell)
param(
    [string]$InputFile = "traps/developer-workflow/16-pull-request.md",
    [switch]$RunTrapSuite,
    [switch]$Help
)

if ($Help) {
    Write-Host "AegisFlow: Autonomous Unattended Engineering Agent" -ForegroundColor Cyan
    Write-Host "Usage:"
    Write-Host "  .\run.ps1                                       # Run default unattended triage demo"
    Write-Host "  .\run.ps1 -InputFile <path>                     # Triage a specific PR / build log"
    Write-Host "  .\run.ps1 -RunTrapSuite                         # Run full adversarial Trap Pack suite"
    exit 0
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  🛡️ AegisFlow: Autonomous Unattended Engineering Agent" -ForegroundColor Green
Write-Host "  Agentware 2026 Hackathon | Developer Workflow Track" -ForegroundColor Yellow
Write-Host "============================================================" -ForegroundColor Cyan

if ($RunTrapSuite) {
    Write-Host "Running Trap Pack Verification Suite..." -ForegroundColor Yellow
    pytest tests/trap_pack/ -v
    exit $LASTEXITCODE
}

Write-Host "Starting unattended triage on: $InputFile" -ForegroundColor Green
python -m src.cli triage --input $InputFile
