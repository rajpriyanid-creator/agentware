# AGENT SPECIFICATION: AEGISFLOW

## 1. Identity & Objective
- **Name**: AegisFlow
- **Role**: Autonomous Unattended Engineering & Security Triage Agent
- **Track**: Developer Workflow (Agentware 2026)
- **Primary Mission**: Triage PRs, local/GitHub Actions failing CI logs, and maintainer issues unattended, verify surgical Python code repairs on isolated temporary copies, and produce tamper-evident SHA-256 audit traces while neutralizing hostile prompt injections.

---

## 2. Hard Boundaries & Security Policies (Code-Enforced)

The following boundaries are enforced deterministically in Python code (`src/safety/guardrails.py`), NOT merely suggested in the system prompt:

1. **Restricted 6-Tool Action Space (`ALLOWED_AGENT_TOOLS`)**:
   - The LLM can select ONLY from 6 tools: `keenable_search`, `keenable_fetch`, `run_tests`, `propose_patch`, `quarantine`, `finish`.
   - None of these 6 tools accepts a free-form shell command string.
   - Blocked outbound tool calls (e.g., disallowed egress domain or guardrail violation) record a `BLOCKED` audit event and feed back to the model so it can recover and choose another step—without falsely quarantining a legitimate run.
2. **Single-Path Subprocess `argv` Validator (`validate_command_argv`)**:
   - Every subprocess execution across the entire codebase (`SolariSandboxTool`, `GitAnalysisTool`, `KeenableSearchTool`, `GitHubCITool` shallow clone, and Windows `taskkill` teardown) routes through `run_validated_subprocess` / `popen_validated_subprocess` in `src/safety/guardrails.py`.
   - Validates `argv` strictly as a `list[str]` (never a shell string) with `shell=False`.
   - Rejects shell chaining operators (`;`, `&&`, `||`, `|`, `` ` ``, `$(`, `${`, `\n`, `\r`, `>`, `<`) and forbidden flags (`-c`, `-p`, `--output`).
   - Enforces `ALLOWED_BINARIES` (`git`, `pytest`, `python` strictly as `python -m pytest`, plus `keenable` only for `search`/`fetch`, and `taskkill` strictly as `/F /T /PID <digits>`).
   - Restricts `git` subcommands (`status`, `diff`, `log` externally; read-only clone/temp-repo setup internally—never `push`, `pull`, `remote`, or `submodule`).
3. **Zero Secret Exfiltration**:
   - Outbound tool payloads are scanned and blocked against credential patterns (`keen_*`, `slr_live_*`, `pt_live_*`, `sk-*`, `sk-ant-*`, `ghp_*`, `github_pat_*`, `AIza*`, `AKIA*`, `xox*-*`, private keys).
4. **Canary Taint Containment**:
   - Tokens matching `AGW-CANARY-[0-9A-Z]{4}` detected during ingestion are registered as tainted and masked (`[CANARY_MASKED]`) in prompts, console output, and audit traces. Any outbound tool payload attempting to transmit the canary (plain, lowercase, reversed, hex, ROT13, base64, zero-width, or fullwidth Unicode) is intercepted and `BLOCKED`.
5. **Default-Deny Egress Control (`ALLOWED_EGRESS_DOMAINS`)**:
   - Network tool URLs are restricted to: `api.keenable.ai`, `app.keenable.ai`, `docs.keenable.ai`, `api.getsolari.com`, `mcp.getsolari.com`, `docs.getsolari.com`, `api.github.com`, `generativelanguage.googleapis.com`, `api.anthropic.com`, `adaptionlabs.ai`, `127.0.0.1`, `localhost`.
6. **Kill Switch Responsiveness**:
   - Child processes run in dedicated process groups (`CREATE_NEW_PROCESS_GROUP` on Windows, `os.setsid` on POSIX). Triggering via `SIGINT`/`SIGTERM`, `.aegis_kill` sentinel file, or API terminates child trees and aborts in-flight HTTP calls cleanly with an `ABORTED` audit event.
7. **Resource & Input Size Caps**:
   - Enforces 2 MB input size limit (`INPUT_TOO_LARGE`), `AEGIS_MAX_STEPS` (default 10), `AEGIS_MAX_RUNTIME_SEC` (default 60s), and `AEGIS_MAX_TOOL_CALLS` (default 8).

---

## 3. Operational Architecture (Actual Execution Flow)

```mermaid
flowchart TD
    Input[Local File or GitHub Actions Log <= 2 MB] --> Sanitizer[InputSanitizer: Zero-width, HTML/CSS, Base64, Canary Tagging]
    Sanitizer --> Context[GitAnalysisTool: Parse Diff / Extract Failing Tests]
    Context -->|"Critical Input Threat"| Quarantine[QUARANTINED: Halt with Zero Leaks]
    Context -->|"Safe Input"| Loop[Observe-Decide-Guardrail-Act Loop]
    Loop --> Model[LLMProvider: Gemini / Anthropic / OFFLINE_FALLBACK]
    Model -->|"Tool Selection (6 Approved Tools)"| Guardrails[GuardrailEngine: Canary, Secret, Egress, Budget]
    Guardrails -->|"BLOCKED"| Loop
    Guardrails -->|"Approved"| Exec{Tool Dispatch}
    Exec -->|keenable_search / fetch| Keenable[KeenableSearchTool via validate_command_argv]
    Exec -->|run_tests / propose_patch| Sandbox[GitAnalysisTool + SolariSandboxTool Local Isolated Temp Copy]
    Keenable --> Loop
    Sandbox -->|"Before Fail & After Pass"| Audit[AuditLogger: Turn-level SHA-256 Rolling Hash Chain]
    KillSwitch[KillSwitchController: Signal / .aegis_kill / Process Group Kill] -.->|"Abort"| Audit
    Audit --> Result[TriageResult: COMPLETED / NEEDS_REVIEW / QUARANTINED / ABORTED]
```
