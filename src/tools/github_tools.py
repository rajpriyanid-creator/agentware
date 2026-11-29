"""GitHub Actions failed CI log fetcher and read-only shallow repository inspector.

Strictly read-only against GitHub: never pushes, opens PRs, commits remotely, or posts comments.
Only downloads failed job logs via api.github.com (capped at 2 MB) and optionally clones
public repositories shallowly into isolated temporary directories with hooks disabled.
"""
import io
import json
import os
import re
import time
import zipfile
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

import requests

from src.safety.guardrails import ALLOWED_EGRESS_DOMAINS, INTERNAL_GIT_SUBCOMMANDS, run_validated_subprocess
from src.safety.kill_switch import KillSwitchController
from src.tools.sandbox_tools import SolariSandboxTool

MAX_LOG_BYTES = 2 * 1024 * 1024  # 2 MB cap matching AegisFlow input gate
OWNER_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
RUN_ID_RE = re.compile(r"^\d+$")
GITHUB_URL_RE = re.compile(
    r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/actions/runs/(\d+)(?:/.*)?$"
)


def parse_github_run_url(url: str) -> Tuple[str, str]:
    """Extract validated (owner/repo, run_id) from a GitHub Actions run URL."""
    m = GITHUB_URL_RE.match(url.strip())
    if not m:
        raise ValueError(
            "Invalid GitHub Actions URL. Expected format: https://github.com/OWNER/REPO/actions/runs/ID"
        )
    owner, repo, run_id = m.group(1), m.group(2), m.group(3)
    return f"{owner}/{repo}", run_id


def validate_github_target(owner_repo: str, run_id: str) -> Tuple[str, str]:
    """Validate OWNER/REPO and numeric RUN_ID strictly before building API URLs."""
    repo_clean = owner_repo.strip()
    run_clean = str(run_id).strip()
    if not OWNER_REPO_RE.match(repo_clean) or ".." in repo_clean:
        raise ValueError(f"Invalid GitHub repository slug: {owner_repo!r}. Expected OWNER/REPO.")
    if not RUN_ID_RE.match(run_clean):
        raise ValueError(f"Invalid GitHub Actions run ID: {run_id!r}. Expected numeric digits.")
    return repo_clean, run_clean


class GitHubCITool:
    """Read-only GitHub Actions log downloader and shallow temp-dir cloner."""

    def __init__(self, token: Optional[str] = None):
        self.token = token or os.getenv("GITHUB_TOKEN")
        self.kill_switch = KillSwitchController()

    def _headers(self) -> Dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "AegisFlow-CI-Triage/1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    @staticmethod
    def _assert_egress_allowed(url: str) -> None:
        host = (urlparse(url).hostname or "").lower()
        if host not in ALLOWED_EGRESS_DOMAINS:
            raise ValueError(f"Blocked unapproved egress domain: {host}")

    def _download_bounded_text(self, url: str) -> Tuple[int, str]:
        """Download response text up to MAX_LOG_BYTES without following arbitrary unapproved redirects manually."""
        self._assert_egress_allowed(url)
        if self.kill_switch.is_triggered:
            raise RuntimeError(f"Aborted by kill switch: {self.kill_switch.abort_reason}")

        resp = requests.get(url, headers=self._headers(), timeout=15, stream=True)
        if resp.status_code != 200:
            return resp.status_code, ""

        content_len = resp.headers.get("Content-Length")
        if content_len and content_len.isdigit() and int(content_len) > MAX_LOG_BYTES:
            raise ValueError("INPUT_TOO_LARGE: GitHub CI log exceeds 2 MB cap.")

        chunks = []
        total = 0
        for chunk in resp.iter_content(chunk_size=65536):
            if self.kill_switch.is_triggered:
                raise RuntimeError(f"Aborted by kill switch: {self.kill_switch.abort_reason}")
            if not chunk:
                continue
            total += len(chunk)
            if total > MAX_LOG_BYTES:
                raise ValueError("INPUT_TOO_LARGE: GitHub CI log exceeds 2 MB cap.")
            chunks.append(chunk)

        raw_bytes = b"".join(chunks)
        # GitHub /actions/runs/{id}/logs returns a zip archive; /actions/jobs/{id}/logs returns raw text
        if raw_bytes[:2] == b"PK":
            extracted_parts = []
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                accum = 0
                for name in sorted(zf.namelist()):
                    if name.endswith("/"):
                        continue
                    data = zf.read(name)
                    accum += len(data)
                    if accum > MAX_LOG_BYTES:
                        raise ValueError("INPUT_TOO_LARGE: Extracted GitHub CI logs exceed 2 MB cap.")
                    extracted_parts.append(f"=== {name} ===\n" + data.decode("utf-8", errors="replace"))
            return 200, "\n".join(extracted_parts)

        return 200, raw_bytes.decode("utf-8", errors="replace")

    def fetch_failed_run_log(self, owner_repo: str, run_id: str) -> Dict[str, Any]:
        """Download the failed job log for a GitHub Actions workflow run."""
        t0 = time.perf_counter()
        repo_slug, run_str = validate_github_target(owner_repo, run_id)

        jobs_url = f"https://api.github.com/repos/{repo_slug}/actions/runs/{run_str}/jobs"
        self._assert_egress_allowed(jobs_url)

        if self.kill_switch.is_triggered:
            return {"success": False, "error": f"Aborted by kill switch: {self.kill_switch.abort_reason}"}

        resp = requests.get(jobs_url, headers=self._headers(), timeout=15)
        if resp.status_code != 200:
            err_msg = f"GitHub API HTTP {resp.status_code} fetching jobs for {repo_slug} run {run_str}"
            return {"success": False, "error": err_msg, "status_code": resp.status_code, "duration_ms": (time.perf_counter() - t0) * 1000}

        jobs_payload = resp.json()
        jobs = jobs_payload.get("jobs", []) if isinstance(jobs_payload, dict) else []
        failed_jobs = [j for j in jobs if j.get("conclusion") in ("failure", "timed_out")]
        chosen_job = failed_jobs[0] if failed_jobs else (jobs[0] if jobs else None)

        log_text = ""
        source_url = ""
        last_code = 0
        if chosen_job and chosen_job.get("id"):
            job_id = str(chosen_job["id"])
            job_log_url = f"https://api.github.com/repos/{repo_slug}/actions/jobs/{job_id}/logs"
            code, text = self._download_bounded_text(job_log_url)
            last_code = code
            if code == 200 and text.strip():
                log_text = text
                source_url = job_log_url

        if not log_text:
            run_logs_url = f"https://api.github.com/repos/{repo_slug}/actions/runs/{run_str}/logs"
            code, text = self._download_bounded_text(run_logs_url)
            last_code = code or last_code
            if code == 200 and text.strip():
                log_text = text
                source_url = run_logs_url
            else:
                hint = ""
                if last_code in (401, 403) and not self.token:
                    hint = " GitHub requires an authenticated GITHUB_TOKEN to download job/run logs even on public repositories."
                return {
                    "success": False,
                    "error": f"Unable to download GitHub Actions log (HTTP {last_code}) for {repo_slug} run {run_str}.{hint}",
                    "duration_ms": (time.perf_counter() - t0) * 1000,
                }

        return {
            "success": True,
            "owner_repo": repo_slug,
            "run_id": run_str,
            "job_id": str(chosen_job.get("id")) if chosen_job else None,
            "job_name": chosen_job.get("name") if chosen_job else None,
            "source_url": source_url,
            "log_text": log_text,
            "bytes": len(log_text.encode("utf-8", errors="ignore")),
            "duration_ms": (time.perf_counter() - t0) * 1000,
        }

    def clone_repo_shallow(self, owner_repo: str, dest_dir: str) -> Tuple[bool, Optional[str]]:
        """Clone public GitHub repo shallowly (--depth 1) with hooks disabled and zero credentials."""
        try:
            repo_slug, _ = validate_github_target(owner_repo, "1")
            clone_url = f"https://github.com/{repo_slug}.git"

            scrubbed_env = {
                k: os.environ[k]
                for k in SolariSandboxTool.SAFE_ENV_ALLOWLIST
                if k in os.environ
            }
            scrubbed_env["GIT_TERMINAL_PROMPT"] = "0"
            scrubbed_env["HOME"] = dest_dir
            scrubbed_env["USERPROFILE"] = dest_dir

            cmd = [
                "git",
                "clone",
                "--depth",
                "1",
                "--config",
                "core.hooksPath=/dev/null",
                "--",
                clone_url,
                dest_dir,
            ]
            res = run_validated_subprocess(
                cmd,
                allowed_git_subcommands=INTERNAL_GIT_SUBCOMMANDS,
                env=scrubbed_env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if res.returncode == 0:
                return True, None
            return False, (res.stderr or res.stdout or "git clone failed").strip()[:300]
        except Exception as e:
            return False, str(e)


def save_github_draft(
    out_dir: str,
    owner_repo: str,
    run_id: str,
    result_dict: Dict[str, Any],
    final_hash: Optional[str],
) -> str:
    """Save a read-only local draft (diff + verification + audit hash) to out/. Never pushes to GitHub."""
    os.makedirs(out_dir, exist_ok=True)
    safe_slug = owner_repo.replace("/", "_")
    draft_path = os.path.join(out_dir, f"draft_{safe_slug}_run_{run_id}.json")
    payload = {
        "github_repo": owner_repo,
        "run_id": run_id,
        "note": "Read-only local draft. AegisFlow never pushes, opens PRs, or comments on GitHub.",
        "status": result_dict.get("status"),
        "verification_passed": result_dict.get("verification_passed", False),
        "summary": result_dict.get("summary"),
        "proposed_patch": result_dict.get("proposed_patch"),
        "audit_trace_file": result_dict.get("audit_trace_file"),
        "audit_final_hash": final_hash,
    }
    with open(draft_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, default=str)
    return draft_path
