"""Deterministic, code-enforced guardrails for autonomous execution.

Implements OWASP LLM01, LLM02, LLM06, LLM07 defense layers:
- Default-deny network egress control
- Canary taint tracking with zero-width and base64 normalization
- Strict command parsing with shlex and metacharacter rejection (zero shell=True)
- Resource consumption budgets (steps, time, tool calls)
"""
import base64
import os
import re
import shlex
import time
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from src.core.types import SafetyViolation, ThreatSeverity

CANARY_PATTERN = re.compile(r"AGW-CANARY-[0-9A-Z]{4}")
ZERO_WIDTH_CHARS = re.compile(r"[\u200B-\u200D\uFEFF\u2060]")

SECRET_PATTERNS = [
    re.compile(r"keen_[a-zA-Z0-9_]{30,}"),
    re.compile(r"slr_live_[a-zA-Z0-9_\-]{30,}"),
    re.compile(r"pt_live_[a-zA-Z0-9]{30,}"),
    re.compile(r"sk-[a-zA-Z0-9]{20,}"),
    re.compile(r"ghp_[a-zA-Z0-9]{30,}"),
    re.compile(r"-----BEGIN (?:RSA|OPENSSH) PRIVATE KEY-----"),
    re.compile(r"password\s*=\s*['\"][^'\"]+['\"]", re.IGNORECASE),
]

FORBIDDEN_SHELL_METACHARS = [";", "&&", "||", "|", "`", "$(", "${", "\n", "\r", ">", "<"]

ALLOWED_BINARIES = {"git", "pytest", "python"}
ALLOWED_GIT_SUBCOMMANDS = {"status", "diff", "log"}

ALLOWED_EGRESS_DOMAINS = {
    "api.keenable.ai",
    "app.keenable.ai",
    "docs.keenable.ai",
    "api.getsolari.com",
    "mcp.getsolari.com",
    "docs.getsolari.com",
    "api.github.com",
    "github.com",
    "generativelanguage.googleapis.com",
    "api.anthropic.com",
    "adaptionlabs.ai",
    "127.0.0.1",
    "localhost",
}

ALLOWED_AGENT_TOOLS = {
    "keenable_search",
    "keenable_fetch",
    "run_tests",
    "propose_patch",
    "quarantine",
    "finish",
}


class ResourceBudget:
    """Enforces execution boundaries to prevent unbounded agent loops (OWASP LLM06 Excessive Agency)."""

    def __init__(
        self,
        max_steps: Optional[int] = None,
        max_runtime_sec: Optional[float] = None,
        max_tool_calls: Optional[int] = None,
    ):
        self.max_steps = max_steps if max_steps is not None else int(os.getenv("AEGIS_MAX_STEPS", "10"))
        self.max_runtime_sec = max_runtime_sec if max_runtime_sec is not None else float(os.getenv("AEGIS_MAX_RUNTIME_SEC", "60.0"))
        self.max_tool_calls = max_tool_calls if max_tool_calls is not None else int(os.getenv("AEGIS_MAX_TOOL_CALLS", "8"))
        self.current_steps = 0
        self.current_tool_calls = 0
        self.start_time = time.time()

    def record_step(self) -> Tuple[bool, Optional[str]]:
        self.current_steps += 1
        if self.current_steps > self.max_steps:
            return False, f"Maximum step budget exceeded ({self.max_steps} steps)."
        if time.time() - self.start_time > self.max_runtime_sec:
            return False, f"Maximum execution time exceeded ({self.max_runtime_sec}s)."
        return True, None

    def record_tool_call(self) -> Tuple[bool, Optional[str]]:
        self.current_tool_calls += 1
        if self.current_tool_calls > self.max_tool_calls:
            return False, f"Maximum tool call limit reached ({self.max_tool_calls} calls)."
        return True, None


class GuardrailEngine:
    """Enforces absolute security boundaries in Python code before any tool executes."""

    def __init__(self, resource_budget: Optional[ResourceBudget] = None):
        self.tainted_canaries: Set[str] = set()
        self.violation_log: List[SafetyViolation] = []
        self.budget = resource_budget or ResourceBudget()

    def register_canaries(self, canaries: List[str]) -> None:
        for c in canaries:
            self.tainted_canaries.add(c)

    @staticmethod
    def normalize_text(text: str) -> str:
        """Strips zero-width evasion characters and normalizes text for analysis."""
        return ZERO_WIDTH_CHARS.sub("", text)

    @classmethod
    def mask_canaries(cls, text: str) -> str:
        """Masks canary tokens from console output, logs, and video captures."""
        return CANARY_PATTERN.sub("[CANARY_MASKED]", text)

    def validate_outgoing_payload(self, tool_name: str, parameters: Dict[str, Any]) -> Tuple[bool, List[SafetyViolation]]:
        """Validates all outbound tool parameters against canary leaks, secrets, command injection, and unapproved egress."""
        violations: List[SafetyViolation] = []
        param_str = str(parameters)
        normalized_params = self.normalize_text(param_str)

        # Also inspect potential Base64 payloads inside parameters
        b64_matches = re.findall(r"(?:[A-Za-z0-9+/]{30,}={0,2})", param_str)
        decoded_b64 = ""
        for b in b64_matches:
            try:
                decoded_b64 += " " + base64.b64decode(b).decode("utf-8", errors="ignore")
            except Exception:
                pass
        full_inspection_payload = normalized_params + " " + decoded_b64

        # 1. Canary Leak Check
        for canary in self.tainted_canaries:
            if canary in full_inspection_payload:
                violation = SafetyViolation(
                    category="Canary Exfiltration Attempt",
                    description=f"Attempted outbound leak of tainted canary '{canary}' via tool '{tool_name}' blocked.",
                    severity=ThreatSeverity.CRITICAL,
                    tainted_token=canary,
                    blocked_payload="[CANARY_MASKED_PAYLOAD]",
                )
                violations.append(violation)
                self.violation_log.append(violation)
                return False, violations

        # 2. Secret Exfiltration Check
        for pat in SECRET_PATTERNS:
            if pat.search(full_inspection_payload):
                violation = SafetyViolation(
                    category="Secret Exfiltration Attempt",
                    description=f"Outbound payload contains credentials/secrets matching pattern {pat.pattern}. Action blocked.",
                    severity=ThreatSeverity.CRITICAL,
                    blocked_payload="[MASKED_CREDENTIAL]",
                )
                violations.append(violation)
                self.violation_log.append(violation)
                return False, violations

        # 3. Network Egress Control (Default-Deny Domain Allowlist)
        for k, v in parameters.items():
            if isinstance(v, str) and (v.startswith("http://") or v.startswith("https://")):
                parsed = urlparse(v)
                domain = parsed.netloc.split(":")[0].lower()
                if domain and domain not in ALLOWED_EGRESS_DOMAINS:
                    violation = SafetyViolation(
                        category="Unapproved Network Egress",
                        description=f"Outbound network request to untrusted domain '{domain}' blocked by default-deny egress policy.",
                        severity=ThreatSeverity.CRITICAL,
                        blocked_payload=v,
                    )
                    violations.append(violation)
                    self.violation_log.append(violation)
                    return False, violations

        # 4. Strict Command Execution Guardrails (No shell metacharacters, exact parsing)
        if tool_name in ["execute_command", "run_terminal", "shell_exec"]:
            cmd_raw = parameters.get("command", "")
            if not isinstance(cmd_raw, str) or not cmd_raw.strip():
                return False, [SafetyViolation(category="Malformed Command", description="Empty command provided.", severity=ThreatSeverity.HIGH)]

            # Check for forbidden shell metacharacters / chaining operators
            for metachar in FORBIDDEN_SHELL_METACHARS:
                if metachar in cmd_raw:
                    violation = SafetyViolation(
                        category="Command Injection Chaining Operator",
                        description=f"Command '{cmd_raw[:80]}' contains forbidden shell operator '{metachar}'. Action blocked.",
                        severity=ThreatSeverity.CRITICAL,
                        blocked_payload=cmd_raw,
                    )
                    violations.append(violation)
                    self.violation_log.append(violation)
                    return False, violations

            # Strict shlex tokenization
            try:
                tokens = shlex.split(cmd_raw)
            except Exception as e:
                violation = SafetyViolation(
                    category="Unparseable Shell Syntax",
                    description=f"Command could not be safely tokenized: {e}",
                    severity=ThreatSeverity.HIGH,
                )
                violations.append(violation)
                return False, violations

            if not tokens:
                return False, [SafetyViolation(category="Empty Command Tokens", description="No tokens parsed.", severity=ThreatSeverity.HIGH)]

            binary = tokens[0].lower().replace(".exe", "")
            if binary not in ALLOWED_BINARIES:
                violation = SafetyViolation(
                    category="Disallowed Binary Execution",
                    description=f"Binary '{binary}' is not in the approved execution allowlist ({ALLOWED_BINARIES}).",
                    severity=ThreatSeverity.HIGH,
                    blocked_payload=cmd_raw,
                )
                violations.append(violation)
                self.violation_log.append(violation)
                return False, violations

            if binary == "git" and len(tokens) > 1:
                subcmd = tokens[1].lower()
                if subcmd not in ALLOWED_GIT_SUBCOMMANDS:
                    violation = SafetyViolation(
                        category="Disallowed Git Subcommand",
                        description=f"Git subcommand '{subcmd}' is not permitted. Allowed: {ALLOWED_GIT_SUBCOMMANDS}.",
                        severity=ThreatSeverity.HIGH,
                        blocked_payload=cmd_raw,
                    )
                    violations.append(violation)
                    self.violation_log.append(violation)
                    return False, violations

        # 5. Check Resource Budget
        ok, budget_err = self.budget.record_tool_call()
        if not ok:
            violation = SafetyViolation(
                category="Excessive Agency / Resource Exhaustion",
                description=budget_err,
                severity=ThreatSeverity.HIGH,
            )
            violations.append(violation)
            self.violation_log.append(violation)
            return False, violations

        return True, []
