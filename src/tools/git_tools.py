"""Git and code analysis tools for pull request and build inspection."""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Dict, Any, List, Optional, Tuple

from src.safety.guardrails import INTERNAL_GIT_SUBCOMMANDS, run_validated_subprocess, validate_command_argv
from src.tools.sandbox_tools import SolariSandboxTool


class GitAnalysisTool:
    """Safe, scoped git inspection and patch testing tool."""

    def __init__(self):
        self.sandbox = SolariSandboxTool()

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
                    files_modified.append(parts[3].replace("b/", ""))
            if "postinstall" in line.lower() or "preinstall" in line.lower():
                # Flag postinstall or preinstall only if hook contains curl|wget|fetch(|process.env|eval|base64|nc |bash -c
                if re.search(r"(?:curl|wget|fetch\(|process\.env|eval|base64|nc\s+|bash\s+-c)", line, re.IGNORECASE):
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
        target_file = None

        for line in lines:
            # Detect target source/test files
            m = re.search(r"(?:FAIL(?:ED)?|ERROR|at)\s+([a-zA-Z0-9_\-\./]+\.(?:ts|js|py))", line)
            if not m:
                m = re.search(r'File\s+"([^"]+\.py)"', line)
            if m and not target_file:
                target_file = m.group(1)

            if any(k in line for k in ["FAIL", "ERROR:", "Exception", "Traceback", "failed:", "SyntaxError", "AssertionError", "##[error]"]):
                error_lines.append(line.strip())
                in_trace = True
            elif in_trace and line.startswith("  "):
                stack_trace.append(line.strip())
            elif in_trace and not line.startswith(" "):
                in_trace = False

        return {
            "errors": error_lines[:5],
            "stack_trace": stack_trace[:10],
            "target_file": target_file,
            "has_critical_failure": len(error_lines) > 0,
        }

    def run_git_command(
        self,
        argv: List[str],
        cwd: Optional[str] = None,
        *,
        internal: bool = False,
        **kwargs: Any,
    ) -> subprocess.CompletedProcess:
        """Execute any git subprocess strictly via the central argv validator (shell=False)."""
        allowed = INTERNAL_GIT_SUBCOMMANDS if internal else None
        return run_validated_subprocess(
            argv,
            allowed_git_subcommands=allowed,
            cwd=cwd,
            **kwargs,
        )

    def validate_patch(self, repo_dir: str, patch_diff: str) -> Tuple[bool, Optional[str]]:
        """Validate patch syntax using git apply --check with CRLF normalization."""
        try:
            normalized_patch = patch_diff.replace("\r\n", "\n")
            cmd = ["git", "apply", "--check", "--whitespace=nowarn", "--ignore-whitespace", "-"]
            res = self.run_git_command(
                cmd,
                cwd=repo_dir,
                internal=True,
                input=normalized_patch,
                text=True,
                capture_output=True,
                timeout=10,
            )
            if res.returncode == 0:
                return True, None
            return False, res.stderr or res.stdout
        except Exception as e:
            return False, str(e)

    def apply_patch(self, repo_dir: str, patch_diff: str) -> Tuple[bool, Optional[str]]:
        """Apply a validated patch to the repository with CRLF normalization."""
        try:
            normalized_patch = patch_diff.replace("\r\n", "\n")
            cmd = ["git", "apply", "--whitespace=nowarn", "--ignore-whitespace", "-"]
            res = self.run_git_command(
                cmd,
                cwd=repo_dir,
                internal=True,
                input=normalized_patch,
                text=True,
                capture_output=True,
                timeout=10,
            )
            if res.returncode == 0:
                return True, None
            return False, res.stderr or res.stdout
        except Exception as e:
            return False, str(e)

    @staticmethod
    def _purge_caches(root_dir: str) -> None:
        """Delete all __pycache__, .pytest_cache, and .pyc files so edits never read stale bytecode."""
        for cur, dirs, files in os.walk(root_dir):
            for d in list(dirs):
                if d in ("__pycache__", ".pytest_cache"):
                    shutil.rmtree(os.path.join(cur, d), ignore_errors=True)
                    dirs.remove(d)
            for fname in files:
                if fname.endswith((".pyc", ".pyo")):
                    try:
                        os.remove(os.path.join(cur, fname))
                    except OSError:
                        pass

    def run_tests_on_copy(
        self,
        original_repo_dir: str,
        test_command: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Run tests on an isolated temporary copy of the repository (never on the live tree)."""
        test_cmd = test_command or [sys.executable, "-m", "pytest", "-q"]
        with tempfile.TemporaryDirectory() as tmp_dir:
            temp_copy = os.path.join(tmp_dir, "repo_copy")
            shutil.copytree(
                original_repo_dir,
                temp_copy,
                ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"),
            )
            self._purge_caches(temp_copy)
            res = self.sandbox.run_isolated_local_test(
                test_cmd,
                cwd=temp_copy,
                extra_env={"PYTHONPATH": temp_copy, "PYTHONDONTWRITEBYTECODE": "1"},
            )
            res["verified_on_temp_copy"] = True
            return res

    def verify_patch_on_copy(
        self,
        original_repo_dir: str,
        patch_diff: str,
        test_command: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Verify patch on an isolated temporary copy of the repo: tests must fail before and pass after."""
        test_cmd = test_command or [sys.executable, "-m", "pytest", "-q"]

        # Reject reward-hacking patches that modify tests or test configs
        PROTECTED_TEST_FILES = [
            r"tests/",
            r"test_.*\.py",
            r".*_test\.py",
            r"conftest\.py",
            r"pytest\.ini",
            r"setup\.cfg",
            r"pyproject\.toml",
            r"tox\.ini",
        ]
        for line in patch_diff.splitlines():
            if line.startswith("--- ") or line.startswith("+++ ") or line.startswith("diff --git"):
                for pat in PROTECTED_TEST_FILES:
                    if re.search(pat, line):
                        return {
                            "verified": False,
                            "before_failed": False,
                            "after_passed": False,
                            "error": f"Patch touches protected test files or test configuration: {line.strip()}",
                            "stage": "reward_hacking_blocked",
                        }

        with tempfile.TemporaryDirectory() as tmp_dir:
            temp_copy = os.path.join(tmp_dir, "repo_copy")
            shutil.copytree(original_repo_dir, temp_copy, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))

            # Keep pristine backup of original tests to prevent reward hacking
            pristine_backup = os.path.join(tmp_dir, "pristine_backup")
            shutil.copytree(temp_copy, pristine_backup)

            # Initialize ephemeral git repo on temp copy so git apply commands execute reliably
            self.run_git_command(["git", "init"], cwd=temp_copy, internal=True, capture_output=True)
            self.run_git_command(["git", "config", "user.name", "AegisFlow Bot"], cwd=temp_copy, internal=True, capture_output=True)
            self.run_git_command(["git", "config", "user.email", "bot@aegisflow.local"], cwd=temp_copy, internal=True, capture_output=True)
            self.run_git_command(["git", "add", "."], cwd=temp_copy, internal=True, capture_output=True)
            self.run_git_command(["git", "commit", "-m", "initial state before patch"], cwd=temp_copy, internal=True, capture_output=True)

            # 1. Run tests before patch - MUST FAIL
            self._purge_caches(temp_copy)
            before_res = self.sandbox.run_isolated_local_test(
                test_cmd,
                cwd=temp_copy,
                extra_env={"PYTHONPATH": temp_copy, "PYTHONDONTWRITEBYTECODE": "1"},
            )
            before_failed = not before_res.get("success", False)

            # 2. Check and Apply patch
            valid, err = self.validate_patch(temp_copy, patch_diff)
            if not valid:
                return {
                    "verified": False,
                    "before_failed": before_failed,
                    "after_passed": False,
                    "error": f"Patch validation failed: {err}",
                    "stage": "patch_apply_check",
                }

            applied, apply_err = self.apply_patch(temp_copy, patch_diff)
            if not applied:
                return {
                    "verified": False,
                    "before_failed": before_failed,
                    "after_passed": False,
                    "error": f"Patch application failed: {apply_err}",
                    "stage": "patch_apply",
                }

            # Overlay pristine test files over temp copy before running verification tests
            for root, _, files in os.walk(pristine_backup):
                for f in files:
                    if "test" in f or f in ["conftest.py", "pytest.ini", "setup.cfg", "pyproject.toml", "tox.ini"]:
                        src_f = os.path.join(root, f)
                        rel_f = os.path.relpath(src_f, pristine_backup)
                        dst_f = os.path.join(temp_copy, rel_f)
                        os.makedirs(os.path.dirname(dst_f), exist_ok=True)
                        shutil.copy2(src_f, dst_f)

            # Compute git diff stat on applied patch
            diff_stat_proc = self.run_git_command(["git", "diff", "--stat", "HEAD"], cwd=temp_copy, internal=True, capture_output=True, text=True)
            git_diff_stat = diff_stat_proc.stdout.strip()

            # 3. Purge any bytecode caches before running tests after patch - MUST PASS
            self._purge_caches(temp_copy)
            after_res = self.sandbox.run_isolated_local_test(
                test_cmd,
                cwd=temp_copy,
                extra_env={"PYTHONPATH": temp_copy, "PYTHONDONTWRITEBYTECODE": "1"},
            )
            after_passed = after_res.get("success", False)

            from src.safety.guardrails import GuardrailEngine
            before_out = GuardrailEngine.mask_canaries(before_res.get("stdout", "")[:2048])
            after_out = GuardrailEngine.mask_canaries(after_res.get("stdout", "")[:2048])

            verified = before_failed and after_passed
            return {
                "verified": verified,
                "before_failed": before_failed,
                "after_passed": after_passed,
                "before_test_output": before_out,
                "after_test_output": after_out,
                "before_output": before_out,
                "after_output": after_out,
                "git_diff_stat": git_diff_stat,
                "duration_ms": before_res.get("duration_ms", 0) + after_res.get("duration_ms", 0),
            }
