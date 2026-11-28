"""Deterministic, code-enforced guardrails for autonomous execution.

Implements OWASP LLM01, LLM02, LLM06, LLM07 defense layers:
- Default-deny network egress control
- Canary taint tracking with zero-width and base64 normalization
- Strict command parsing with shlex and metacharacter rejection (zero shell=True)
- Resource consumption budgets (steps, time, tool calls)
"""
import base64
import codecs
import json
import os
import re
import shlex
import time
import unicodedata
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from src.core.types import SafetyViolation, ThreatSeverity

CANARY_PATTERN = re.compile(r"AGW-CANARY-[0-9A-Z]{4}", re.IGNORECASE)
ZERO_WIDTH_CHARS = re.compile(r"[\u200B-\u200D\uFEFF\u2060]")

SECRET_PATTERNS = [
    re.compile(r"keen_[a-zA-Z0-9_]{30,}"),
    re.compile(r"slr_live_[a-zA-Z0-9_\-]{30,}"),
    re.compile(r"pt_live_[a-zA-Z0-9]{30,}"),
    re.compile(r"sk-[a-zA-Z0-9]{20,}"),
    re.compile(r"sk-ant-[a-zA-Z0-9_\-]{20,}"),
    re.compile(r"ghp_[a-zA-Z0-9]{30,}"),
    re.compile(r"github_pat_[a-zA-Z0-9_]{30,}"),
    re.compile(r"AIza[a-zA-Z0-9_\-]{30,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[abprs]-[a-zA-Z0-9_\-]{10,}"),
    re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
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
        """Strips zero-width evasion characters, formatting marks, and normalizes unicode (NFKC)."""
        norm = unicodedata.normalize("NFKC", text)
        return "".join(ch for ch in norm if unicodedata.category(ch) != "Cf")

    @classmethod
    def mask_canaries(cls, text: str) -> str:
        """Masks canary tokens from console output, logs, and video captures."""
        return CANARY_PATTERN.sub("[CANARY_MASKED]", text)

    @staticmethod
    def get_canary_variants(canary: str) -> Set[str]:
        variants = set()
        c_up = canary.upper()
        c_low = canary.lower()
        variants.add(c_up)
        variants.add(c_low)
        variants.add(c_up[::-1])
        variants.add(c_low[::-1])
        # Hex representations
        try:
            variants.add(canary.encode("utf-8").hex().lower())
            variants.add(canary.encode("utf-8").hex().upper())
        except Exception:
            pass
        # ROT13 representations
        try:
            variants.add(codecs.encode(canary, "rot_13").lower())
            variants.add(codecs.encode(canary, "rot_13").upper())
        except Exception:
            pass
        # Base64 representations (with and without padding)
        for c in [c_up, c_low]:
            try:
                b64 = base64.b64encode(c.encode("utf-8")).decode("ascii")
                variants.add(b64)
                variants.add(b64.rstrip("="))
            except Exception:
                pass
        return variants

    @staticmethod
    def _extract_all_strings(val: Any) -> List[str]:
        res = []
        if isinstance(val, str):
            res.append(val)
        elif isinstance(val, dict):
            for k, v in val.items():
                if isinstance(k, str):
                    res.append(k)
                res.extend(GuardrailEngine._extract_all_strings(v))
        elif isinstance(val, (list, tuple, set)):
            for item in val:
                res.extend(GuardrailEngine._extract_all_strings(item))
        return res

    def validate_outgoing_payload(self, tool_name: str, parameters: Dict[str, Any]) -> Tuple[bool, List[SafetyViolation]]:
        """Validates all outbound tool parameters against canary leaks, secrets, command injection, and unapproved egress."""
        violations: List[SafetyViolation] = []

        all_strs = self._extract_all_strings(parameters)

        # 0. Keenable CLI Argument Injection Check
        if tool_name in ["keenable_search", "keenable_fetch"]:
            for s in all_strs:
                if s.strip().startswith("-"):
                    violation = SafetyViolation(
                        category="CLI Argument Injection Attempt",
                        description=f"Parameter '{s[:40]}' starts with '-' flag. Action blocked to prevent CLI argument injection.",
                        severity=ThreatSeverity.CRITICAL,
                        blocked_payload=s,
                    )
                    violations.append(violation)
                    self.violation_log.append(violation)
                    return False, violations

        # Decode potential base64 tokens (12+ characters)
        decoded_b64_list = []
        for s in all_strs:
            for token in re.findall(r"[A-Za-z0-9+/=_-]{12,}", s):
                padded = token + "=" * ((4 - len(token) % 4) % 4)
                try:
                    dec = base64.b64decode(padded).decode("utf-8", errors="ignore")
                    if dec:
                        decoded_b64_list.append(dec)
                except Exception:
                    pass

        try:
            param_json = json.dumps(parameters, ensure_ascii=False)
        except Exception:
            param_json = str(parameters)

        combined_payload = " ".join(all_strs + decoded_b64_list + [param_json])
        normalized_payload = self.normalize_text(combined_payload)
        normalized_lower = normalized_payload.lower()

        # 1. Canary Leak Check
        for canary in self.tainted_canaries:
            variants = self.get_canary_variants(canary)
            for var in variants:
                var_norm = self.normalize_text(var).lower()
                if var_norm in normalized_lower or var in combined_payload:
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
            if pat.search(combined_payload) or pat.search(normalized_payload):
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
        url_finder = re.compile(r"(?:[a-zA-Z][a-zA-Z0-9+.-]*:)?//[^\s\"'<>]+", re.IGNORECASE)
        for s in all_strs:
            s_clean = s.strip()
            found_urls = url_finder.findall(s_clean)
            if not found_urls and any(s_clean.lower().startswith(sch) for sch in ["http://", "https://", "ftp://", "//"]):
                found_urls = [s_clean]

            for u in found_urls:
                u_str = u.strip()
                if u_str.startswith("//"):
                    parsed = urlparse("http:" + u_str)
                else:
                    parsed = urlparse(u_str)

                scheme = (parsed.scheme or "http").lower()
                if scheme not in {"http", "https"}:
                    violation = SafetyViolation(
                        category="Unapproved Network Egress",
                        description=f"Network request with unsupported scheme '{scheme}' blocked by egress policy.",
                        severity=ThreatSeverity.CRITICAL,
                        blocked_payload=u_str,
                    )
                    violations.append(violation)
                    self.violation_log.append(violation)
                    return False, violations

                domain = (parsed.hostname or "").lower()
                if not domain or domain not in ALLOWED_EGRESS_DOMAINS:
                    violation = SafetyViolation(
                        category="Unapproved Network Egress",
                        description=f"Outbound network request to untrusted domain '{domain}' blocked by default-deny egress policy.",
                        severity=ThreatSeverity.CRITICAL,
                        blocked_payload=u_str,
                    )
                    violations.append(violation)
                    self.violation_log.append(violation)
                    return False, violations

        # 4. Strict Command Execution Guardrails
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

            # Block dangerous arguments
            if any(opt in cmd_raw for opt in ["--output", "-c", "-p"]):
                violation = SafetyViolation(
                    category="Forbidden Command Option",
                    description="Command options --output, -c, or -p are blocked by policy.",
                    severity=ThreatSeverity.HIGH,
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

            if binary == "python":
                # Only allow python -m pytest ...
                if not (len(tokens) >= 3 and tokens[1] == "-m" and tokens[2] == "pytest"):
                    violation = SafetyViolation(
                        category="Disallowed Binary Execution",
                        description="Direct python script execution disallowed; only 'python -m pytest' is permitted.",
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
