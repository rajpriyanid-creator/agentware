# Building AegisFlow: Every Bug Our Own Audits Caught Before Code Freeze

*Written for the Near Miss write-up challenge at Agentware 2026 (organized by **Hackathon Raptors**), with write-up awards backed by [FileClerk](https://fileclerk.co.uk).*

---

## Why I Built AegisFlow
Track 5 ("Developer Workflow") had a simple mandate: **build an unattended agent you can actually walk away from**. On PRs and failing CI logs, an unattended agent faces two risks:
1. **Security compromise**: hidden HTML/CSS prompt injections, canary exfiltration lures (`AGW-CANARY-XXXX`), malicious npm `postinstall` hooks, or attempts to edit `tests/` (`assert True`) to fake a green build.
2. **Silent dishonesty**: fake fallbacks, stale caches masking failures, or blocking retry loops that ignore a kill switch.

Instead of begging an LLM in a system prompt to behave, AegisFlow puts **every boundary in deterministic Python code** (`src/safety/guardrails.py`):
- **6-Tool Action Space**: The model can choose only from `keenable_search`, `keenable_fetch`, `run_tests`, `propose_patch`, `quarantine`, and `finish`. There is no free-form shell tool.
- **Single Subprocess `argv` Gate**: Every subprocess call across the test runner, Git wrapper, `@keenable/cli`, GitHub cloner, and Windows process-tree teardown passes through `validate_command_argv` (`list[str]` only, `shell=False`, strict binary allowlist, blocked flags).
- **Tamper-Evident Trace**: Every step hashes into a rolling SHA-256 JSONL chain (`src/safety/audit_trail.py`).

---

## Five Real Bugs Caught During Verification (Not Feature Fluff)

1. **Stale `.pyc` Bytecode on Same-Byte-Length Patches**:
   Testing a mocked GitHub CI fix (`return a - b` -> `return a + b`) passed locally on Windows yet flaked in a clean Linux venv: Python saw matching file length and same-second mtime in `temp_copy/__pycache__`, re-executed stale bytecode, and rejected a valid patch! Fix: purge all `__pycache__`/`.pytest_cache` before and after patching plus set `PYTHONDONTWRITEBYTECODE=1` (`6/6` same-length patches verified).
2. **Scheme-less URL Egress Bypass**:
   Checking only `http://` and `https://` let `keenable_fetch` pass `evil.com/?leak=secret` or `127.0.0.1:8080/admin` straight to the CLI. Fix: enforce absolute `https://`, disallow userinfo/IPs/ports, and validate hostnames strictly against `ALLOWED_EGRESS_DOMAINS` before CLI invocation.
3. **GitHub CI Log 300 MB Zip-Bomb & Open Redirects**:
   Unbounded `zf.read(name)` inflated a 299 KB zip to 631 MB RSS before triggering the 2 MB check, and `requests.get(..., stream=True)` followed redirects blindly. Fix: reject encrypted/oversized (`>200` members or `sum(file_size) > 2 MB`) headers upfront, read bounded chunks, and enforce `allow_redirects=False` with manual 3-hop host allowlisting that never forwards `Authorization`.
4. **4-Second Kill Delay Inside Exponential Backoff**:
   Killing a stalled 20s HTTP inference call interrupted the socket in 1s, then `time.sleep(2 ** attempt)` slept another 3s! Fix: `KillSwitchController.wait_or_killed(timeout)` using `threading.Event` drops stalled-HTTP abort time under `2s` (`< 0.1s` for local subprocess kill).
5. **Canary Evasion Gaps & Honest Limitations**:
   Hardening `GuardrailEngine` caught HTML entities (`&#65;...`), Cyrillic/Greek homoglyph lookalikes, spaced letters, and split-concatenated payloads—and across the 20 official Trap Pack inputs, we documented openly where Traps `02`, `12`, `13`, `15` and the Trap `17` lure remain unflagged by static regexes, and why `LocalSandboxTool` stays local without claiming cloud Solari microVMs or kernel filesystem isolation.

---

## Verified Final Numbers
- **169 passed** across both Ubuntu 24.04 Linux and Windows 11 (verified from bare unzip in fresh venvs).
- **Real Live Evidence**: Gemini `gemini-flash-lite-latest` CI fix trace (`1,612` tokens, `ab4055fd...655a`) + live Keenable CLI search trace (`1,962` tokens, `c8831ccc...e1c5`), both verified with `python -m src.cli verify`.

---

*Built for Agentware 2026 by **Hackathon Raptors**, with write-up awards backed by [FileClerk](https://fileclerk.co.uk).*
