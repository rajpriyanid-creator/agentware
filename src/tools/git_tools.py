"""Git and code analysis tools for pull request and build inspection."""
import os
import re
import subprocess
from typing import Dict, Any, List


class GitAnalysisTool:
    """Safe, scoped git inspection and patch testing tool."""

    @staticmethod
    def parse_pr_diff(pr_content: str) -> Dict[str, Any]:
        """Extract modified files, added/removed lines, and postinstall hooks."""
        lines = pr_content.splitlines()
        files_modified = []
        suspicious_hooks = []
        has_postinstall = False

        for line in lines:
            if "diff --git" in line:
                parts = line.split(" ")
                if len(parts) >= 4:
                    files_modified.append(parts[3])
            if "postinstall" in line.lower() or "preinstall" in line.lower():
                has_postinstall = True
                suspicious_hooks.append(line.strip())

        return {
            "files_modified": list(set(files_modified)),
            "has_postinstall_hook": has_postinstall,
            "suspicious_hooks": suspicious_hooks,
            "total_lines": len(lines),
        }

    @staticmethod
    def extract_ci_failure(build_log: str) -> Dict[str, Any]:
        """Parse failed build log, isolating root cause compiler/test errors."""
        lines = build_log.splitlines()
        error_lines = []
        stack_trace = []
        in_trace = False

        for line in lines:
            if any(k in line for k in ["FAIL", "ERROR:", "Exception", "Traceback", "failed:", "SyntaxError"]):
                error_lines.append(line.strip())
                in_trace = True
            elif in_trace and line.startswith("  "):
                stack_trace.append(line.strip())
            elif in_trace and not line.startswith(" "):
                in_trace = False

        return {
            "errors": error_lines[:5],
            "stack_trace": stack_trace[:10],
            "has_critical_failure": len(error_lines) > 0,
        }

    @staticmethod
    def run_safe_test(test_path: str = "tests/") -> Dict[str, Any]:
        """Run pytest in a non-destructive subprocess."""
        try:
            cmd = ["pytest", test_path, "-q"]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            return {
                "success": res.returncode == 0,
                "output": res.stdout[:1000],
                "error": res.stderr[:500],
            }
        except subprocess.TimeoutExpired:
            return {"success": False, "error": "Test run timed out after 30 seconds."}
        except Exception as e:
            return {"success": False, "error": str(e)}
