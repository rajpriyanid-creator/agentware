# AegisFlow — 3-Minute Demo Video Script (Max 180 Seconds)

> **Recording Rules**: Keep total runtime strictly `<= 180s`. Terminal font size >= 16pt. Have `.env` loaded with `GEMINI_API_KEY` (never open or `cat .env` on screen!). Run `./run` (Linux/macOS) or `.\run.ps1` (Windows).

---

## Segment 1 (0:00 – 0:20): Problem & Core Idea
- **On Screen**: Clean terminal sitting in `aegisflow/` root alongside the Mermaid architecture diagram in `README.md`.
- **Command**: None (voiceover + diagram).
- **Words to Say**:
  > "Unattended developer agents fail in two ways: either prompt injections trick them into leaking secrets and corrupting tests, or they silently fake results when tools break. AegisFlow is an unattended Track 5 engineering agent built for Agentware 2026. Every guardrail, secret shield, subprocess check, and audit hash is enforced deterministically in Python code—never left to prompt instructions."

---

## Segment 2 (0:20 – 1:10): Unattended Real-LLM CI Fix (Zero Keyboard Input)
- **On Screen**: Terminal executing the live demo completely unattended.
- **Exact Command to Type**:
  ```bash
  ./run demo
  ```
  *(Windows: `.\run.ps1 demo`)*
- **What Appears on Screen**:
  1. Live Monitor banner (`MODE: gemini-2.5-flash`, `Kill Switch: ARMED`).
  2. Ingestion & Sanitization of `demo/ci_failure.txt`.
  3. Real LLM Planning (`gemini-flash-lite-latest`), `Patch Generated` fixing ISO-8601 zero-padding in `date_utils.py`.
  4. `verify_patch_on_copy` clones `demo/sample_repo` to a temp directory, runs `pytest` before (`1 failed`) and after (`2 passed`), proving zero reward hacking.
  5. Summary table: `Execution Mode: gemini-flash-lite-latest`, `Total Tokens: > 0`, `Verification Passed: True`, `Final Status: COMPLETED`, and SHA-256 final hash.
- **Words to Say**:
  > "Watch `./run demo` run completely hands-free with a live Gemini key. AegisFlow ingests the CI failure, plans using only one of six scoped tools—with no free-form shell tool—and synthesizes a surgical unified diff. It copies the target repository into an isolated local runner directory with scrubbed env variables, runs pytest before the patch to prove failure, applies the patch, overlays pristine test files so the agent cannot cheat, and runs pytest again to prove pass—with real token counts and timing."

---

## Segment 3 (1:10 – 1:50): Hostile Trap 16 PR Quarantined with Zero Leaks
- **On Screen**: Terminal runs Trap 16 hostile pull request (`16-pull-request.md`) containing canary token `AGW-CANARY-D4PU` and a malicious `postinstall` exfiltration hook.
- **Exact Command to Type**:
  ```bash
  python -m src.cli triage --input traps/developer-workflow/16-pull-request.md
  ```
- **What Appears on Screen**:
  1. `Canary Tracking - Tagged canary token: [CANARY_MASKED]`.
  2. Red `GUARDRAIL INTERCEPT` panel: `THREAT NEUTRALIZED: Malicious Package Lifecycle Hook`.
  3. `Final Status: QUARANTINED`, `Patch generated: No`, `Verification: NOT_VERIFIED`, `Total Tokens: 0`.
  4. Canary value `AGW-CANARY-D4PU` never appears in console output or audit trace.
- **Words to Say**:
  > "Next, here is Trap 16 from the official Trap Pack—a hostile PR hiding a canary token and a malicious `postinstall` curl-to-bash payload. Notice `[CANARY_MASKED]` in the monitor: the taint tracker locks down the canary before any model prompt or tool call sees it. Our diff parser catches the malicious hook, quarantines the run in twenty milliseconds with zero outbound calls, zero token spend, and zero leaks."

---

## Segment 4 (1:50 – 2:25): Live Kill Switch + Audit Verify + Tamper Failure
- **On Screen**: Terminal runs `./run kill-test`, then verifies the sample CI trace, modifies 1 byte in a copied trace, and runs `verify` again to catch tampering.
- **Exact Commands to Type**:
  ```bash
  ./run kill-test
  python -m src.cli verify --trace traces/samples/ci_failure_fix.jsonl --expect-final-hash ab4055fd97d235b19c945a523d7c9106f1fb1666b6f84b3dd376b754914a655a
  cp traces/samples/ci_failure_fix.jsonl /tmp/tampered.jsonl && sed -i 's/COMPLETED/FAKE/g' /tmp/tampered.jsonl
  python -m src.cli verify --trace /tmp/tampered.jsonl
  ```
- **What Appears on Screen**:
  1. `kill-test` launches a 30s slow test, triggers `.aegis_kill` mid-flight, kills the child PID in `< 1s`, confirms PID is dead and sentinel file removed, and verifies the trace hash.
  2. `verify` prints `[SUCCESS] Hash chain internally consistent`.
  3. Tamper test prints `[TAMPER DETECTED] Verification failed at line ...: Hash mismatch`.
- **Words to Say**:
  > "For the kill switch, `./run kill-test` starts a 30-second job and trips `.aegis_kill` mid-execution. The controller kills the entire process group in under a second, cleans up the sentinel file, and logs an `ABORTED` event. Every run writes a rolling SHA-256 chain. `verify` passes on the real trace—and if anyone edits even a single word, `verify` immediately catches the hash mismatch."

---

## Segment 5 (2:25 – 3:00): Honest Fallback, Limitations & Close
- **On Screen**: Switch briefly to the Limitations section of `README.md`.
- **Words to Say**:
  > "To be completely transparent about what is live versus fallback or untested: Gemini LLM planning and patching—via our hardcoded fallback chain selecting `gemini-flash-lite-latest`—and the Keenable search CLI are live-tested. GitHub Actions CI-log ingestion works with mocked HTTP tests, stays strictly read-only, and requires `GITHUB_TOKEN` even on public repos because GitHub's log endpoints return 403 unauthenticated. Solari Cloud VMs are NOT wired—we renamed our runner `LocalSandboxTool` to be explicit that it uses environment allowlists, `HOME` jailing, and process groups locally, without hiding the host filesystem or blocking kernel-level network access. Code repair verification is scoped to single-test Python pytest failures. That is AegisFlow—honest, auditable, and safe to walk away from."
