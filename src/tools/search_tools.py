"""Keenable search and markdown documentation fetching tool."""
import os
import subprocess
import shutil
import time
from typing import Dict, Any, List, Optional


class KeenableSearchTool:
    """Uses Keenable CLI / API to retrieve live web search results and clean markdown."""

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.getenv("KEENABLE_API_KEY")
        self.cli_path = shutil.which("keenable")
        if not self.cli_path:
            user_cargo_bin = os.path.expanduser("~/.cargo/bin/keenable.exe")
            if os.path.exists(user_cargo_bin):
                self.cli_path = user_cargo_bin

    def search(self, query: str, max_results: int = 3) -> Dict[str, Any]:
        """Execute a live web search for upstream documentation or CVEs."""
        t0 = time.perf_counter()
        if not self.cli_path:
            return {
                "success": False,
                "error": "Keenable CLI not found on PATH or ~/.cargo/bin",
                "query": query,
                "results": [],
                "duration_ms": (time.perf_counter() - t0) * 1000,
            }

        try:
            cmd = [self.cli_path, "search", query, "--max-results", str(max_results)]
            env = os.environ.copy()
            if self.api_key:
                env["KEENABLE_API_KEY"] = self.api_key

            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, env=env)
            duration_ms = (time.perf_counter() - t0) * 1000
            if proc.returncode == 0:
                return {
                    "success": True,
                    "query": query,
                    "raw_output": proc.stdout,
                    "duration_ms": duration_ms,
                }
            else:
                return {
                    "success": False,
                    "error": (proc.stderr or proc.stdout).strip(),
                    "query": query,
                    "duration_ms": duration_ms,
                }
        except subprocess.TimeoutExpired:
            return {
                "success": False,
                "error": "Keenable search timed out after 15s",
                "query": query,
                "duration_ms": (time.perf_counter() - t0) * 1000,
            }
        except Exception as e:
            return {
                "success": False,
                "error": str(e),
                "query": query,
                "duration_ms": (time.perf_counter() - t0) * 1000,
            }

    def fetch_markdown(self, url: str) -> Dict[str, Any]:
        """Fetch any URL converted to token-efficient clean markdown."""
        t0 = time.perf_counter()
        if not self.cli_path:
            return {
                "success": False,
                "error": "Keenable CLI not available",
                "url": url,
                "duration_ms": (time.perf_counter() - t0) * 1000,
            }

        try:
            cmd = [self.cli_path, "fetch", url]
            env = os.environ.copy()
            if self.api_key:
                env["KEENABLE_API_KEY"] = self.api_key

            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, env=env)
            duration_ms = (time.perf_counter() - t0) * 1000
            if proc.returncode == 0:
                return {
                    "success": True,
                    "url": url,
                    "markdown": proc.stdout[:4000],
                    "duration_ms": duration_ms,
                }
            else:
                return {
                    "success": False,
                    "error": (proc.stderr or proc.stdout).strip(),
                    "url": url,
                    "duration_ms": duration_ms,
                }
        except subprocess.TimeoutExpired:
            return {
                "success": False,
                "error": "Keenable fetch timed out after 15s",
                "url": url,
                "duration_ms": (time.perf_counter() - t0) * 1000,
            }
        except Exception as e:
            return {
                "success": False,
                "error": str(e),
                "url": url,
                "duration_ms": (time.perf_counter() - t0) * 1000,
            }
