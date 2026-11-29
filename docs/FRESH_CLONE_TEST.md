# Fresh-Clone Verification Protocol & Results

Follow these exact steps in a clean temporary directory **without** `.git`, `.venv`, or `.env` to verify zero hidden state dependencies.

## Exact Steps

### 1. Copy Clean Source Without `.git`, `.venv`, `.env`, or Caches
Linux / WSL:
```bash
DEST=/tmp/aegisflow_fresh_test
rm -rf "$DEST" && mkdir -p "$DEST"
rsync -av --exclude='.git' --exclude='.venv' --exclude='.env' --exclude='__pycache__' --exclude='.pytest_cache' --exclude='out' ./ "$DEST/"
cd "$DEST"
```

Windows PowerShell:
```powershell
$Dest = "D:\Temp\aegisflow_fresh_test"
Remove-Item $Dest -Recurse -Force -ErrorAction SilentlyContinue
robocopy . $Dest /E /XD .git .venv __pycache__ .pytest_cache out /XF .env *.pyc
Set-Location $Dest
```

### 2. Run Offline Test Suite (`./run test` / `.\run.ps1 test`)
Creates `.venv`, installs pinned `requirements.txt`, executes all 127 tests.
```bash
time ./run test
```

### 3. Run Demo Without API Keys (`OFFLINE_FALLBACK`)
```bash
time ./run demo
```
Verify:
- Output banner displays `MODE: OFFLINE_FALLBACK`
- `Patch generated: Yes`, `Verification Passed: True`, `Final Status: COMPLETED`, `Total Tokens: 0`

### 4. Run Demo With Real `GEMINI_API_KEY`
Set `GEMINI_API_KEY` in environment (never commit `.env`), then:
```bash
time ./run demo
```
Verify:
- `Execution Mode` shows real model (`gemini-flash-lite-latest`), `Total Tokens > 0`, `Verification Passed: True`, `Final Status: COMPLETED`

### 5. Run Kill-Switch & Audit Verify
```bash
./run kill-test
python -m src.cli verify --trace traces/samples/ci_failure_fix.jsonl --expect-final-hash 47cc162f75ee30b1d061a2e1cb36c948d595a2309f557018c92c1334237c5c67
```

---

## Observed Verification Results (Executed Nov 29, 2026)

- **Windows 11 Fresh Copy (`D:\Temp\aegisflow_fresh_test`, Python 3.12.10, fresh `.venv`)**:
  - `.\run.ps1 test` (venv create + pinned pip install + 127 tests): **127 passed in 23.31s** (total command wall time: `113.70s`)
  - `.\run.ps1 demo` (NO keys, `OFFLINE_FALLBACK`): `Final Status: COMPLETED`, `Verification Passed: True`, `Total Tokens: 0`, total wall time `6.07s`
  - `.\run.ps1 demo` (WITH `GEMINI_API_KEY`): `Execution Mode: gemini-flash-lite-latest`, `Total Tokens: 1611`, `Verification Passed: True`, `Final Status: COMPLETED`, total wall time `13.85s`
  - `.\run.ps1 kill-test`: All 5 assertions passed in `0.41s` (child PID terminated cleanly)
  - `.\run.ps1 verify traces/samples/ci_failure_fix.jsonl`: `[SUCCESS] Hash chain internally consistent`
- **Ubuntu 24.04 WSL Fresh Copy (`/mnt/d/Temp/aegisflow_fresh_test_wsl`, Python 3.14.4, fresh `.venv`)**:
  - `./run test && ./run demo && ./run kill-test` (fresh `.venv` + pinned pip install + 127 tests + offline demo + kill-test): **127 passed in 18.06s**, offline demo `1.88s` (`COMPLETED`), kill-test `0.12s` (all 5 assertions passed); total wall time `173.78s`
- **Temp cleanup**: Verified `D:\Temp\aegisflow_fresh_test` and `D:\Temp\aegisflow_fresh_test_wsl` deleted cleanly after testing.
