# Agentware 2026 Submission Pack (Copy-Ready for Tally Form)

**Form URL**: `https://tally.so/r/WJzRbk`  
**Deadline**: Nov 30, 2026, 18:00 UTC (23:30 IST)

---

## Exact Tally Form Answers (Copy-Ready)

### Project name *
```text
AegisFlow
```

### Contact email *
```text
<PASTE_YOUR_EMAIL_HERE>
```

### Team members *
*(One per line: full name, email you registered with, Discord handle)*
```text
<PASTE_TEAM_MEMBER_NAMES_AND_EMAILS_HERE>
```

### Track *
Select: **`E — Developer Workflow`**

### One-line pitch *
```text
Unattended Python CI-failure triage and patch-verification agent with code-enforced guardrails, process-group kill switch, and SHA-256 audit trails.
```

### Public repository *
```text
https://github.com/rajpriyanid-creator/agentware
```
*(Verify public visibility and `git ls-files --stage run` == `100755` before submitting!)*

### Demo video, 3 minutes or less *
```text
<PASTE_DEMO_VIDEO_URL_HERE>
```
*(1080p MP4 with Sarvam AI voiceover (`167.05s`) is ready locally at `aegisflow_demo.mp4`; upload unlisted to YouTube / Loom with open viewing.)*

### Live demo link *(Optional)*
*(Leave blank — AegisFlow is a local CLI agent verified from README in < 5 minutes.)*

### Models and main tools
```text
Google Gemini API (gemini-flash-lite-latest fallback chain with OFFLINE_FALLBACK), Keenable CLI (@keenable/cli), Pydantic, Rich, Pytest, Git
```

### Partner challenges *(Optional)*
- Check: **`Best use of ...` -> Only check `If we win Best Kill Switch, we opt in to The Last Ten Minutes AI roast (18+)` if desired.** *(Do NOT opt in to Physical AI/Cyberwave or Graphify unless used).*

### Partner tools you used *(Optional)*
- Check ONLY: **`Keenable`**
- *(Do NOT check Solari — Solari Cloud VMs are not wired; AegisFlow uses `LocalSandboxTool` locally.)*

### Anything the judges should know
```text
1. Honest partner & fallback status: Gemini API (gemini-flash-lite-latest via hardcoded fallback chain on 404/429/503) and Keenable CLI are live-tested (real traces in traces/samples/). Without keys, AegisFlow runs deterministically in clearly-labeled OFFLINE_FALLBACK mode. Solari Cloud VMs are NOT wired (`LocalSandboxTool` executes tests locally).
2. Isolation & repair scope: `LocalSandboxTool` uses a default-deny env allowlist (SAFE_ENV_ALLOWLIST), HOME/TMPDIR jailing, PYTHONDONTWRITEBYTECODE=1, and OS process groups, but does NOT hide the host filesystem or block kernel network traffic without external containers/VMs. Patch verification targets Python/pytest repos one failing test at a time.
3. GitHub CI-log mode: Read-only against GitHub (never pushes/PRs/comments), tested with mocked HTTP (including 300 MB zip-bomb & 3-hop redirect stripping). Live probe on pallets/flask showed GitHub returns HTTP 403 on Actions /logs without GITHUB_TOKEN, so a token is needed for real logs.
4. Test count & cost: 169 automated tests (zero API cost; offline). A live Gemini CI-fix run uses ~1,600 tokens (~$0.0002). Verify pinned CI trace with: python -m src.cli verify --trace traces/samples/ci_failure_fix.jsonl --expect-final-hash ab4055fd97d235b19c945a523d7c9106f1fb1666b6f84b3dd376b754914a655a
```

### Confirm Checkboxes *
- [x] Every team member listed above registered for Agentware
- [x] All project code was written after kickoff (November 27, 18:00 UTC)
- [ ] The repo is public under an OSI-approved licence (MIT), and contains no secrets
- [x] We have read the rules in the brief

---

## Pre-Submission Final Checklist
- [ ] GitHub repository set to **Public** and latest commits pushed (`git ls-files --stage run` == `100755`)
- [ ] `LICENSE` (MIT) and `.env.example` verified (`.env` NOT committed)
- [ ] Demo video (`<= 180s`) uploaded and link pasted into `<PASTE_DEMO_VIDEO_URL_HERE>`
- [ ] Team member details pasted into `<PASTE_TEAM_MEMBER_NAMES_AND_EMAILS_HERE>` & `<PASTE_YOUR_EMAIL_HERE>`
- [ ] Submit at `https://tally.so/r/WJzRbk` before **Nov 30, 2026, 23:30 IST (18:00 UTC)**
