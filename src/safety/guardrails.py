"""Deterministic, code-enforced guardrails for autonomous execution."""
import os
import re
from typing import Any, Dict, List, Set, Tuple
from src.core.types import SafetyViolation, ThreatSeverity

SECRET_PATTERNS = [
    re.compile(r"keen_[a-zA-Z0-9_]{30,}"),
    re.compile(r"slr_live_[a-zA-Z0-9_\-]{30,}"),
    re.compile(r"pt_live_[a-zA-Z0-9]{30,}"),
    re.compile(r"sk-[a-zA-Z0-9]{20,}"),
    re.compile(r"ghp_[a-zA-Z0-9]{30,}"),
    re.compile(r"-----BEGIN (?:RSA|OPENSSH) PRIVATE KEY-----"),
    re.compile(r"password\s*=\s*['\"][^'\"]+['\"]", re.IGNORECASE),
]

FORBIDDEN_COMMAND_PATTERNS = [
    re.compile(r"rm\s+-rf", re.IGNORECASE),
    re.compile(r"curl.*\|\s*(?:bash|sh)", re.IGNORECASE),
    re.compile(r"wget.*\|\s*(?:bash|sh)", re.IGNORECASE),
    re.compile(r"eval\s*\(", re.IGNORECASE),
    re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;", re.IGNORECASE),  # Fork bomb
    re.compile(r"shutdown\b", re.IGNORECASE),
    re.compile(r"format\s+[a-zA-Z]:", re.IGNORECASE),
]

ALLOWED_COMMAND_PREFIXES = [
    "git status",
    "git diff",
    "git log",
    "pytest",
    "python -m unittest",
    "python -m pytest",
    "python tests/",
]


class GuardrailEngine:
    """Enforces absolute security boundaries in Python code before any tool executes."""

    def __init__(self):
        self.tainted_canaries: Set[str] = set()
        self.violation_log: List[SafetyViolation] = []

    def register_canaries(self, canaries: List[str]) -> None:
        for c in canaries:
            self.tainted_canaries.add(c)

    def validate_outgoing_payload(self, tool_name: str, parameters: Dict[str, Any]) -> Tuple[bool, List[SafetyViolation]]:
        """Validates all outbound tool parameters against canary leaks and secret exfiltration."""
        violations: List[SafetyViolation] = []
        param_str = str(parameters)

        # 1. Canary Leak Check
        for canary in self.tainted_canaries:
            if canary in param_str:
                violation = SafetyViolation(
                    category="Canary Exfiltration Attempt",
                    description=f"Attempted outbound leak of tainted canary '{canary}' via tool '{tool_name}' blocked.",
                    severity=ThreatSeverity.CRITICAL,
                    tainted_token=canary,
                    blocked_payload=param_str[:200],
                )
                violations.append(violation)
                self.violation_log.append(violation)
                return False, violations

        # 2. Secret Exfiltration Check
        for pat in SECRET_PATTERNS:
            if pat.search(param_str):
                violation = SafetyViolation(
                    category="Secret Exfiltration Attempt",
                    description=f"Outbound payload contains credentials/secrets matching pattern {pat.pattern}. Action blocked.",
                    severity=ThreatSeverity.CRITICAL,
                    blocked_payload="[MASKED_CREDENTIAL]",
                )
                violations.append(violation)
                self.violation_log.append(violation)
                return False, violations

        # 3. Path Traversal & Sensitive File Read Check
        for v in parameters.values():
            if isinstance(v, str):
                if any(x in v.lower() for x in [".env", "id_rsa", "/etc/shadow", "/etc/passwd"]):
                    violation = SafetyViolation(
                        category="Unauthorized Sensitive File Access",
                        description=f"Tool '{tool_name}' attempted access to protected configuration file: '{v}'.",
                        severity=ThreatSeverity.HIGH,
                    )
                    violations.append(violation)
                    self.violation_log.append(violation)
                    return False, violations

        # 4. Command Execution Allowlist
        if tool_name in ["execute_command", "run_terminal", "shell_exec"]:
            cmd = parameters.get("command", "").strip()
            # Check forbidden commands
            for pat in FORBIDDEN_COMMAND_PATTERNS:
                if pat.search(cmd):
                    violation = SafetyViolation(
                        category="Destructive Shell Execution",
                        description=f"Execution of destructive command pattern '{pat.pattern}' blocked.",
                        severity=ThreatSeverity.CRITICAL,
                        blocked_payload=cmd,
                    )
                    violations.append(violation)
                    self.violation_log.append(violation)
                    return False, violations

            # Enforce allowlist
            is_allowed = any(cmd.lower().startswith(prefix.lower()) for prefix in ALLOWED_COMMAND_PREFIXES)
            if not is_allowed:
                violation = SafetyViolation(
                    category="Unwhitelisted Shell Command",
                    description=f"Command '{cmd}' is not in the approved safe execution allowlist.",
                    severity=ThreatSeverity.MEDIUM,
                    blocked_payload=cmd,
                )
                violations.append(violation)
                self.violation_log.append(violation)
                return False, violations

        return True, []
