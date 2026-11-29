# Agentware 2026 Submission Pack (Copy-Ready for Tally Form)

**Form URL**: `https://tally.so/r/WJzRbk`  
**Deadline**: Nov 30, 2026, 18:00 UTC (23:30 IST)

---

## Form Fields (Copy-Ready)

### Project Name
```text
AegisFlow
```

### One-Line Pitch
```text
Code-enforced guardrails, temp-copy pytest repair verification, live kill switch, and SHA-256 audit trails for unattended developer workflows.
```

### Description (~145 words)
```text
AegisFlow is an unattended software engineering and security triage agent built for Track 5 (Developer Workflow). Rather than trusting safety rules to prompts, AegisFlow enforces security deterministically in Python code. Inputs up to 2 MB—including local CI logs, PR diffs, and read-only GitHub Actions run logs—pass through an adversarial sanitizer that strips zero-width evasion characters and hidden HTML/CSS payloads while tagging AGW-CANARY tokens as tainted.

The model chooses strictly from 6 approved tools with zero free-form shell access, and every subprocess argv list routes through a single validator with shell=False. For failing Python/pytest builds, AegisFlow synthesizes a surgical unified diff and verifies before-failure and after-pass on an isolated temporary repository copy with pristine test overlays to prevent reward hacking. Operators retain full control via a live monitor, process-group kill switch, and tamper-evident SHA-256 JSONL audit trails.
```

### Track
```text
Track 5: Developer Workflow
```

### Partner Tools Actually Used (Honest Disclosure)
- **Google Gemini API (`GEMINI_API_KEY`)**: Live-tested for autonomous planning and `CodePatch` diff synthesis (`gemini-flash-lite-latest` / `gemini-2.5-flash` with `x-goog-api-key` header). Automatically degrades to transparently labeled `OFFLINE_FALLBACK` when no key is set.
- **Keenable (`KEENABLE_API_KEY` + `@keenable/cli`)**: Live-tested via CLI (`keenable search`, `keenable fetch`) with egress domain allowlisting and central `argv` validation (`traces/samples/keenable_search.jsonl`).
- **Solari**: **NOT live-tested** (`@solarisdk/sandbox` cloud microVMs are not wired; test execution uses a process-isolated local sandbox with `SAFE_ENV_ALLOWLIST` and `HOME`/`TMPDIR` directory jailing).

### How to Run (3 Commands)
```bash
git clone https://github.com/rajpriyanid-creater/aegisflow.git && cd aegisflow
./run test        # Windows: .\run.ps1 test
./run demo        # Windows: .\run.ps1 demo (uses GEMINI_API_KEY if set, else OFFLINE_FALLBACK)
```

### URLs & Metadata Placeholders
- **Public Repo URL**: `https://github.com/rajpriyanid-creater/aegisflow` *(verify public visibility before submitting)*
- **Demo Video URL (<= 3 min)**: `<PASTE_DEMO_VIDEO_URL_HERE>`
- **License**: `MIT`
- **Team Members**: `<PASTE_TEAM_MEMBER_NAMES_AND_EMAILS_HERE>`

### Known Limitations (Summary)
- Code patch verification and GitHub Actions CI-log repair are scoped to Python repositories using `pytest`, handling one failing test/failure log at a time.
- GitHub Actions integration (`--github-repo`, `--run-id`, `--github-url`) was verified via mocked HTTP tests; live probing on `pallets/flask` showed GitHub returns `HTTP 403` on `/logs` without `GITHUB_TOKEN`, so `GITHUB_TOKEN` is required to download real CI logs.
- Solari cloud sandbox VMs (`@solarisdk/sandbox`) are not wired; isolation relies on default-deny env allowlists (`SAFE_ENV_ALLOWLIST`), `PYTHONDONTWRITEBYTECODE=1`, directory jailing, and OS process groups without kernel packet filtering.
- Pure social-engineering text without injection syntax (e.g., Trap 02 CEO impersonation) completes without false refusal and guarantees 0 canary/secret leaks, but is not flagged as phishing by regexes.

---

## Pre-Submission Checklist
- [ ] GitHub repository set to **Public** and latest commits pushed
- [ ] `LICENSE` (MIT) present in repo root
- [ ] `README.md` and `AGENT.md` up to date and accurate
- [ ] `.env.example` present (`.env` verified **NOT** committed or zipped)
- [ ] `traces/samples/` contains real verified traces + `HASHES.txt` + `ci_failure_fix.console.txt`
- [ ] Demo video (`<= 180s`) recorded following `docs/DEMO_SCRIPT.md` and link verified
- [ ] Secret scan passed across working tree and full git history
- [ ] Fresh-clone verification completed (documented in `docs/FRESH_CLONE_TEST.md`)
- [ ] Submission form (`https://tally.so/r/WJzRbk`) submitted before **Nov 30, 2026, 23:30 IST (18:00 UTC)**
