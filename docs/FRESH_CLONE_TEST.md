# Fresh-Clone Verification Protocol & Results

Follow these exact steps in a clean temporary directory **without** `.git`, `.venv`, or `.env` to verify zero hidden state dependencies.

## Exact Steps

### 1. Copy Clean Source Without `.git`, `.venv`, `.env`, or Caches
Linux / WSL (from bare unzip of `aegisflow.zip`):
```bash
DEST=/tmp/aegisflow_fresh_test
rm -rf "$DEST" && mkdir -p "$DEST"
unzip -q aegisflow.zip -d "$DEST"
cd "$DEST"
```

Windows PowerShell:
```powershell
$Dest = "D:\Temp\aegisflow_fresh_test"
Remove-Item $Dest -Recurse -Force -ErrorAction SilentlyContinue
Expand-Archive aegisflow.zip -DestinationPath $Dest
Set-Location $Dest
```

### 2. Run Offline Test Suite (`./run test` / `.\run.ps1 test`)
Creates `.venv`, installs pinned `requirements.txt`, executes all 163 tests.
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
python -m src.cli verify --trace traces/samples/ci_failure_fix.jsonl --expect-final-hash ab4055fd97d235b19c945a523d7c9106f1fb1666b6f84b3dd376b754914a655a
```

---

## Observed Verification Results (Bare Unzip Check — Nov 29, 2026)
- **Linux Ubuntu 24.04 Bare Unzip (`/mnt/d/Temp/aegisflow_bare_unzip`, Python 3.14.4, no `.git`/`.venv`/`.env`)**:
  - `./run test` (creates `.venv`, installs pinned `requirements.txt`, executes all 163 tests): **163 passed in 32.13s**
  - `./run demo` (`OFFLINE_FALLBACK`): `Execution Mode: OFFLINE_FALLBACK`, `Final Status: COMPLETED`, `Verification Passed: True`, `Total Tokens: 0`, demo elapsed `1.97s`
  - **Combined wall time (`./run test && ./run demo` from bare unzip)**: `196.63s`
- **Temp cleanup**: Deleted `/mnt/d/Temp/aegisflow_bare_unzip` cleanly after verification.
