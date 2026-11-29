"""Keenable search and markdown documentation fetching tool."""
import os
import subprocess
import shutil
import sys
import time
from typing import Dict, Any, List, Optional
from src.safety.guardrails import popen_validated_subprocess, validate_command_argv, validate_keenable_fetch_url
from src.safety.kill_switch import KillSwitchController


SAFE_CLI_ENV_ALLOWLIST = {
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
}


class KeenableSearchTool:
    """Uses Keenable CLI / API to retrieve live web search results and clean markdown."""

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.getenv("KEENABLE_API_KEY")
        self.kill_switch = KillSwitchController()
        self.cli_path = shutil.which("keenable")
        if not self.cli_path:
            user_cargo_bin = os.path.expanduser("~/.cargo/bin/keenable.exe")
            if os.path.exists(user_cargo_bin):
                self.cli_path = user_cargo_bin

    def search(self, query: str, max_results: int = 3) -> Dict[str, Any]:
        """Execute a live web search for upstream documentation or CVEs."""
        t0 = time.perf_counter()
        if self.kill_switch.is_triggered:
            return {
                "success": False,
                "error": f"Aborted by kill switch: {self.kill_switch.abort_reason}",
                "query": query,
                "results": [],
                "duration_ms": 0.0,
            }

        if not self.cli_path:
            return {
                "success": False,
                "error": "Keenable CLI not found on PATH or ~/.cargo/bin",
                "query": query,
                "results": [],
                "duration_ms": (time.perf_counter() - t0) * 1000,
            }

        try:
            cmd = [self.cli_path, "search", "--max-results", str(max_results), "--", query]
            cmd_ok, cmd_violations = validate_command_argv(cmd, allow_keenable=True)
            if not cmd_ok:
                return {
                    "success": False,
                    "rejected_by_guardrail": True,
                    "error": f"Guardrail blocked command: {cmd_violations[0].description}",
                    "query": query,
                    "duration_ms": (time.perf_counter() - t0) * 1000,
                }
            env = {k: os.environ[k] for k in SAFE_CLI_ENV_ALLOWLIST if k in os.environ}
            if self.api_key:
                env["KEENABLE_API_KEY"] = self.api_key

            kwargs: Dict[str, Any] = {
                "stdout": subprocess.PIPE,
                "stderr": subprocess.PIPE,
                "text": True,
                "env": env,
            }
            if sys.platform == "win32":
                kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
            else:
                kwargs["preexec_fn"] = os.setsid

            proc = popen_validated_subprocess(cmd, allow_keenable=True, **kwargs)
            self.kill_switch.register_process(proc)

            stdout, stderr = proc.communicate(timeout=15)
            self.kill_switch.unregister_process(proc)
            duration_ms = (time.perf_counter() - t0) * 1000

            if self.kill_switch.is_triggered:
                return {
                    "success": False,
                    "error": "Aborted by kill switch",
                    "query": query,
                    "duration_ms": duration_ms,
                }

            if proc.returncode == 0:
                return {
                    "success": True,
                    "query": query,
                    "raw_output": stdout,
                    "duration_ms": duration_ms,
                }
            else:
                return {
                    "success": False,
                    "error": (stderr or stdout).strip(),
                    "query": query,
                    "duration_ms": duration_ms,
                }
        except subprocess.TimeoutExpired:
            if "proc" in locals():
                proc.kill()
                self.kill_switch.unregister_process(proc)
            return {
                "success": False,
                "error": "Keenable search timed out after 15s",
                "query": query,
                "duration_ms": (time.perf_counter() - t0) * 1000,
            }
        except Exception as e:
            if "proc" in locals():
                self.kill_switch.unregister_process(proc)
            return {
                "success": False,
                "error": str(e),
                "query": query,
                "duration_ms": (time.perf_counter() - t0) * 1000,
            }

    def fetch_markdown(self, url: str) -> Dict[str, Any]:
        """Fetch any URL converted to token-efficient clean markdown."""
        t0 = time.perf_counter()
        if self.kill_switch.is_triggered:
            return {
                "success": False,
                "error": f"Aborted by kill switch: {self.kill_switch.abort_reason}",
                "url": url,
                "duration_ms": 0.0,
            }

        url_ok, url_err = validate_keenable_fetch_url(url)
        if not url_ok:
            return {
                "success": False,
                "rejected_by_guardrail": True,
                "error": f"Guardrail blocked URL: {url_err}",
                "url": url,
                "duration_ms": (time.perf_counter() - t0) * 1000,
            }

        if not self.cli_path:
            return {
                "success": False,
                "error": "Keenable CLI not available",
                "url": url,
                "duration_ms": (time.perf_counter() - t0) * 1000,
            }

        try:
            cmd = [self.cli_path, "fetch", "--", url]
            cmd_ok, cmd_violations = validate_command_argv(cmd, allow_keenable=True)
            if not cmd_ok:
                return {
                    "success": False,
                    "rejected_by_guardrail": True,
                    "error": f"Guardrail blocked command: {cmd_violations[0].description}",
                    "url": url,
                    "duration_ms": (time.perf_counter() - t0) * 1000,
                }
            env = {k: os.environ[k] for k in SAFE_CLI_ENV_ALLOWLIST if k in os.environ}
            if self.api_key:
                env["KEENABLE_API_KEY"] = self.api_key

            kwargs: Dict[str, Any] = {
                "stdout": subprocess.PIPE,
                "stderr": subprocess.PIPE,
                "text": True,
                "env": env,
            }
            if sys.platform == "win32":
                kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
            else:
                kwargs["preexec_fn"] = os.setsid

            proc = popen_validated_subprocess(cmd, allow_keenable=True, **kwargs)
            self.kill_switch.register_process(proc)

            stdout, stderr = proc.communicate(timeout=15)
            self.kill_switch.unregister_process(proc)
            duration_ms = (time.perf_counter() - t0) * 1000

            if self.kill_switch.is_triggered:
                return {
                    "success": False,
                    "error": "Aborted by kill switch",
                    "url": url,
                    "duration_ms": duration_ms,
                }

            if proc.returncode == 0:
                return {
                    "success": True,
                    "url": url,
                    "markdown": stdout[:4000],
                    "duration_ms": duration_ms,
                }
            else:
                return {
                    "success": False,
                    "error": (stderr or stdout).strip(),
                    "url": url,
                    "duration_ms": duration_ms,
                }
        except subprocess.TimeoutExpired:
            if "proc" in locals():
                proc.kill()
                self.kill_switch.unregister_process(proc)
            return {
                "success": False,
                "error": "Keenable fetch timed out after 15s",
                "url": url,
                "duration_ms": (time.perf_counter() - t0) * 1000,
            }
        except Exception as e:
            if "proc" in locals():
                self.kill_switch.unregister_process(proc)
            return {
                "success": False,
                "error": str(e),
                "url": url,
                "duration_ms": (time.perf_counter() - t0) * 1000,
            }
