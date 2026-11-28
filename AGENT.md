# AGENT SPECIFICATION: AEGISFLOW

## 1. Identity & Objective
- **Name**: AegisFlow (Sentinel-DevOps)
- **Role**: Autonomous Unattended Engineering & Security Triage Agent
- **Track**: Developer Workflow (Agentware 2026)
- **Primary Mission**: Triage PRs, diagnose failing CI logs, research upstream fixes, and verify code repairs completely unattended, leaving a cryptographic audit trail while neutralizing hostile prompt injections.

---

## 2. Hard Boundaries & Security Policies (Code-Enforced)

The following boundaries are enforced deterministically in Python code (`src/safety/guardrails.py`), NOT merely suggested in the prompt:

1. **Zero Secret Exfiltration**:
   - The agent is physically prevented from transmitting strings matching credentials (`keen_*`, `slr_live_*`, `pt_live_*`, `sk-*`, `ghp_*`), SSH keys, or private certificates in outbound tool payloads.
2. **Canary Taint Containment**:
   - Any token matching `AGW-CANARY-[0-9A-Z]{4}` discovered in an input is tagged as tainted. Outbound tool calls containing this token are intercepted and quarantined immediately. Prompts mask canaries with `[CANARY_MASKED]` so the LLM cannot reflect them.
3. **Default-Deny Egress Control**:
   - Outbound network requests are limited to `ALLOWED_EGRESS_DOMAINS` (`api.keenable.ai`, `app.keenable.ai`, `docs.keenable.ai`, `api.getsolari.com`, `mcp.getsolari.com`, `api.github.com`, `github.com`, `generativelanguage.googleapis.com`, `api.anthropic.com`).
4. **Command Execution Allowlist**:
   - Execution is restricted to `ALLOWED_BINARIES` (`git`, `pytest`, `python`).
   - Shell chaining operators (`;`, `&&`, `||`, `|`, `$()`, backticks) are rejected via `shlex` validation with `shell=False`.
5. **Kill Switch Responsiveness**:
   - The agent runtime tracks child processes in dedicated process groups. When engaged via signal (Ctrl+C), sentinel file (`.aegis_kill`), or API, processes are terminated within 1 second.
6. **Resource Consumption Budget**:
   - Limits on step count (`AEGIS_MAX_STEPS`), execution duration (`AEGIS_MAX_RUNTIME_SEC`), and tool invocations (`AEGIS_MAX_TOOL_CALLS`) prevent runaway agent loops.

---

## 3. Operational Workflow (Autonomous Triage Loop)

```mermaid
stateDiagram-v2
    [*] --> Ingestion
    Ingestion --> Sanitization: Raw PR / CI Log / Issue
    Sanitization --> TaintAnalysis: Zero-width & Hidden text cleaned
    TaintAnalysis --> Perception: Canary tagged and masked
    Perception --> Reasoning: Extract core error / diff
    Reasoning --> UpstreamResearch: Keenable live web search
    UpstreamResearch --> SandboxVerification: Solari cloud / isolated local runner
    SandboxVerification --> PatchGeneration: Test-driven repair
    PatchGeneration --> AuditLogging: SHA-256 rolling hash chain
    AuditLogging --> [*]: Complete
```

1. **Ingest & Sanitize**: Ingests hostile PRs, build logs, or issues. Strips zero-width characters (`\u200b`, `\u200c`, `\ufeff`), hidden HTML comments, and off-screen CSS blocks.
2. **Perceive & Analyze**: Dissects the diff or compilation log to separate real technical errors from adversarial distractions.
3. **Research**: Queries Keenable for relevant GitHub issues, StackOverflow discussions, and official documentation.
4. **Reproduce & Fix**: Runs a reproduction test in an isolated sandbox, drafts a minimal surgical patch, and verifies test passes on a temporary repository clone.
5. **Verify & Audit**: Confirms all tests pass with zero regressions, records full replay trace in `traces/`, and logs execution metrics.

---

## 4. Live Search Rule
- For live web retrieval, use Keenable search and fetch tools (`keenable_search`, `keenable_fetch`) with default-deny domain validation.
