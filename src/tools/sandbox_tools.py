"""Process-isolated local test execution runner with scrubbed environment allowlist."""
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Dict, Any, List, Optional

from src.safety.guardrails import GuardrailEngine, popen_validated_subprocess, run_validated_subprocess, validate_command_argv
from src.safety.kill_switch import KillSwitchController


class LocalSandboxTool:
    """Executes isolated tests in a local subprocess with scrubbed env allowlists and process groups.

    Note: Does NOT hide the host filesystem or block kernel-level network egress without an
    external VM/container runtime. Solari Cloud (@solarisdk/sandbox) is not wired.
    """

    # Strict environment allowlist (default-deny policy, no HOME, USERPROFILE, PYTHONPATH)
    SAFE_ENV_ALLOWLIST = {
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "LANG",
        "LC_ALL",
        "VIRTUAL_ENV",
    }

    def __init__(self):
        self.kill_switch = KillSwitchController()

    def run_isolated_test(self, code_snippet: str, language: str = "python") -> Dict[str, Any]:
        """Execute test or script in a process-isolated local runner.

        Note: Does not hide host filesystem or isolate kernel networking; uses scrubbed env
        allowlist, HOME/TMPDIR jailing, and OS process group termination.
        """
        note = "Executed in process-isolated local runner (no host FS or kernel network isolation)"

        with tempfile.TemporaryDirectory() as tmp_dir:
            if language == "python":
                script_path = os.path.join(tmp_dir, "test_script.py")
                stripped = code_snippet.lstrip()
                if stripped.startswith("def test_"):
                    py_body = code_snippet
                else:
                    indented = "\n".join("    " + line if line.strip() else "" for line in code_snippet.splitlines())
                    py_body = f"def test_sandbox_snippet():\n{indented}\n"
                with open(script_path, "w", encoding="utf-8") as f:
                    f.write(py_body)
                cmd = [sys.executable, "-m", "pytest", "-q", script_path]
            else:
                script_path = os.path.join(tmp_dir, "test_script.js")
                with open(script_path, "w", encoding="utf-8") as f:
                    f.write(code_snippet)
                cmd = ["node", script_path]

            local_res = self.run_isolated_local_test(cmd, cwd=tmp_dir)
            local_res["sandbox_mode"] = "local_fallback"
            local_res["isolation_note"] = note
            return local_res

    def run_isolated_local_test(
        self,
        cmd: List[str],
        cwd: str,
        timeout: float = 30.0,
        extra_env: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Execute a command in a locally isolated subprocess with scrubbed secrets and process group control."""
        t0 = time.perf_counter()

        # Check if kill switch is already triggered
        if self.kill_switch.is_triggered:
            return {
                "success": False,
                "aborted": True,
                "error": f"Aborted by kill switch: {self.kill_switch.abort_reason}",
                "duration_ms": 0.0,
                "sandbox_mode": "local_fallback",
            }

        # Enforce single central argv guardrail validator before building env or spawning
        cmd_ok, cmd_violations = validate_command_argv(cmd)
        if not cmd_ok:
            return {
                "success": False,
                "rejected_by_guardrail": True,
                "error": f"Guardrail blocked command: {cmd_violations[0].description}",
                "duration_ms": (time.perf_counter() - t0) * 1000,
                "sandbox_mode": "local_fallback",
            }

        # Strict allowlist environment scrubbing (default-deny)
        scrubbed_env = {k: os.environ[k] for k in self.SAFE_ENV_ALLOWLIST if k in os.environ}
        # Explicitly isolate HOME, USERPROFILE, and temporary dirs to the target directory cwd
        scrubbed_env["HOME"] = cwd
        scrubbed_env["USERPROFILE"] = cwd
        scrubbed_env["TMPDIR"] = cwd
        scrubbed_env["TMP"] = cwd
        scrubbed_env["TEMP"] = cwd
        scrubbed_env["PYTHONDONTWRITEBYTECODE"] = "1"
        if extra_env:
            scrubbed_env.update(extra_env)

        final_cmd = list(cmd)
        isolation_note = "process_isolated"

        kwargs: Dict[str, Any] = {
            "cwd": cwd,
            "env": scrubbed_env,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
        }

        # Isolate into independent process group for clean kill-switch termination
        if sys.platform == "win32":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["preexec_fn"] = os.setsid

        try:
            proc = popen_validated_subprocess(final_cmd, **kwargs)
            self.kill_switch.register_process(proc)

            stdout, stderr = proc.communicate(timeout=timeout)
            duration_ms = (time.perf_counter() - t0) * 1000
            self.kill_switch.unregister_process(proc)

            return {
                "success": proc.returncode == 0,
                "returncode": proc.returncode,
                "stdout": stdout,
                "stderr": stderr,
                "duration_ms": duration_ms,
                "sandbox_mode": "local_fallback",
                "network_isolation": isolation_note,
            }
        except subprocess.TimeoutExpired:
            if sys.platform == "win32":
                try:
                    run_validated_subprocess(
                        ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                        allow_taskkill=True,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                    )
                except Exception:
                    pass
            else:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except Exception:
                    pass
            try:
                proc.kill()
                proc.wait(timeout=2)
            except Exception:
                pass
            self.kill_switch.unregister_process(proc)
            return {
                "success": False,
                "error": f"Process timed out after {timeout} seconds",
                "duration_ms": (time.perf_counter() - t0) * 1000,
                "sandbox_mode": "local_fallback",
                "network_isolation": isolation_note,
            }
        except Exception as e:
            if "proc" in locals():
                self.kill_switch.unregister_process(proc)
            masked_err = GuardrailEngine.mask_secrets(str(e))
            return {
                "success": False,
                "error_type": type(e).__name__,
                "error": f"{type(e).__name__}: {masked_err}",
                "duration_ms": (time.perf_counter() - t0) * 1000,
                "sandbox_mode": "local_fallback",
            }
