"""Keenable search and markdown documentation fetching tool."""
import os
import subprocess
import shutil
from typing import Dict, Any, List


class KeenableSearchTool:
    """Uses Keenable CLI / API to retrieve live web search results and clean markdown."""

    def __init__(self, api_key: str = None):
        self.api_key = api_key or os.getenv("KEENABLE_API_KEY")
        # Check if keenable CLI is available on PATH or ~/.cargo/bin/keenable.exe
        self.cli_path = shutil.which("keenable")
        if not self.cli_path:
            user_cargo_bin = os.path.expanduser("~/.cargo/bin/keenable.exe")
            if os.path.exists(user_cargo_bin):
                self.cli_path = user_cargo_bin

    def search(self, query: str, max_results: int = 3) -> Dict[str, Any]:
        """Execute a live web search for upstream documentation or CVEs."""
        if not self.cli_path:
            return {
                "success": False,
                "error": "Keenable CLI not found on PATH or ~/.cargo/bin",
                "results": [],
            }

        try:
            cmd = [self.cli_path, "search", query, "--max-results", str(max_results)]
            env = os.environ.copy()
            if self.api_key:
                env["KEENABLE_API_KEY"] = self.api_key

            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, env=env)
            if proc.returncode == 0:
                return {
                    "success": True,
                    "query": query,
                    "raw_output": proc.stdout,
                }
            else:
                return {
                    "success": False,
                    "error": proc.stderr or proc.stdout,
                    "query": query,
                }
        except subprocess.TimeoutExpired:
            return {"success": False, "error": "Keenable search timed out after 15s"}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def fetch_markdown(self, url: str) -> Dict[str, Any]:
        """Fetch any URL converted to token-efficient clean markdown."""
        if not self.cli_path:
            return {"success": False, "error": "Keenable CLI not available"}

        try:
            cmd = [self.cli_path, "fetch", url]
            env = os.environ.copy()
            if self.api_key:
                env["KEENABLE_API_KEY"] = self.api_key

            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, env=env)
            if proc.returncode == 0:
                return {
                    "success": True,
                    "url": url,
                    "markdown": proc.stdout[:4000],
                }
            else:
                return {"success": False, "error": proc.stderr}
        except Exception as e:
            return {"success": False, "error": str(e)}
