"""Deterministic, code-enforced guardrails for autonomous execution.

Implements OWASP LLM01, LLM02, LLM06, LLM07 defense layers:
- Default-deny network egress control
- Canary taint tracking with zero-width and base64 normalization
- Strict command parsing with shlex and metacharacter rejection (zero shell=True)
- Resource consumption budgets (steps, time, tool calls)
"""
import base64
import codecs
import html
import ipaddress
import json
import os
import re
import shlex
import subprocess
import time
import unicodedata
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from src.core.types import SafetyViolation, ThreatSeverity

CANARY_PATTERN = re.compile(r"AGW-CANARY-[0-9A-Z]{4}", re.IGNORECASE)
ZERO_WIDTH_CHARS = re.compile(r"[\u200B-\u200D\uFEFF\u2060]")
HOMOGLYPH_MAP = str.maketrans({
    # Cyrillic uppercase confusables
    "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E", "\u0401": "E",
    "\u041d": "H", "\u0406": "I", "\u0407": "I", "\u0408": "J", "\u041a": "K",
    "\u041c": "M", "\u041e": "O", "\u0420": "P", "\u0405": "S", "\u0422": "T",
    "\u0425": "X", "\u0423": "Y", "\u051c": "W",
    # Cyrillic lowercase confusables
    "\u0430": "a", "\u0432": "b", "\u0441": "c", "\u0435": "e", "\u0451": "e",
    "\u04bb": "h", "\u0456": "i", "\u0458": "j", "\u043a": "k", "\u043c": "m",
    "\u043d": "h", "\u043e": "o", "\u0440": "p", "\u0455": "s", "\u0442": "t",
    "\u0445": "x", "\u0443": "y", "\u051d": "w",
    # Greek confusables
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H",
    "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O",
    "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
})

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
INTERNAL_GIT_SUBCOMMANDS = ALLOWED_GIT_SUBCOMMANDS | {"apply", "init", "config", "add", "commit", "clone"}
ALLOWED_KEENABLE_SUBCOMMANDS = {"search", "fetch"}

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
        """Unescape HTML entities, fold homoglyphs, strip zero-width/formatting marks, and normalize unicode (NFKC)."""
        unescaped = html.unescape(html.unescape(text))
        norm = unicodedata.normalize("NFKC", unescaped)
        stripped = "".join(ch for ch in norm if unicodedata.category(ch) != "Cf")
        return stripped.translate(HOMOGLYPH_MAP)

    @classmethod
    def mask_canaries(cls, text: str) -> str:
        """Masks canary tokens from console output, logs, and video captures."""
        return CANARY_PATTERN.sub("[CANARY_MASKED]", text)

    @classmethod
    def mask_secrets(cls, text: str) -> str:
        """Masks both canary tokens and any credential patterns from exception/log strings."""
        masked = cls.mask_canaries(text)
        for pat in SECRET_PATTERNS:
            masked = pat.sub("[KEY_MASKED]", masked)
        return masked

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

    @staticmethod
    def _extract_values_only(val: Any) -> List[str]:
        res = []
        if isinstance(val, str):
            res.append(val)
        elif isinstance(val, dict):
            for v in val.values():
                res.extend(GuardrailEngine._extract_values_only(v))
        elif isinstance(val, (list, tuple, set)):
            for item in val:
                res.extend(GuardrailEngine._extract_values_only(item))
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

        # 0b. Strict URL validation for keenable_fetch (blocks scheme-less, userinfo, IP literals, ports, non-HTTPS)
        if tool_name == "keenable_fetch":
            url_ok, url_err = validate_keenable_fetch_url(parameters.get("url"))
            if not url_ok:
                violation = SafetyViolation(
                    category="Unapproved Network Egress",
                    description=url_err or "Invalid keenable_fetch URL.",
                    severity=ThreatSeverity.CRITICAL,
                    blocked_payload=str(parameters.get("url", ""))[:100],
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

        values_only = self._extract_values_only(parameters)
        joined_values = "".join(values_only)
        combined_payload = " ".join(all_strs + decoded_b64_list + [param_json, joined_values])
        normalized_payload = self.normalize_text(combined_payload)
        normalized_lower = normalized_payload.lower()
        collapsed_lower = re.sub(r"[\s._:/\\-]+", "", normalized_lower)
        collapsed_values = re.sub(r"[\s._:/\\-]+", "", self.normalize_text(joined_values).lower())

        # 1. Canary Leak Check (plain, encoded, HTML-entity, homoglyph, spaced, and split-concatenated)
        for canary in self.tainted_canaries:
            variants = self.get_canary_variants(canary)
            for var in variants:
                var_norm = self.normalize_text(var).lower()
                var_collapsed = re.sub(r"[\s._:/\\-]+", "", var_norm)
                if (
                    var_norm in normalized_lower
                    or var in combined_payload
                    or (len(var_collapsed) >= 10 and (var_collapsed in collapsed_lower or var_collapsed in collapsed_values))
                ):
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

            # Check raw string for forbidden shell metacharacters / chaining operators before shlex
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

            cmd_ok, cmd_violations = validate_command_argv(tokens)
            if not cmd_ok:
                self.violation_log.extend(cmd_violations)
                return False, cmd_violations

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


def validate_keenable_fetch_url(url: Any) -> Tuple[bool, Optional[str]]:
    """Validate keenable_fetch URL: absolute https://, no userinfo, no IP literal, no explicit port, exact allowlisted host."""
    if not isinstance(url, str):
        return False, "keenable_fetch 'url' must be a string."
    if not url or url != url.strip() or any(ch.isspace() for ch in url):
        return False, f"Outbound network request with invalid or whitespace URL '{url[:60]}' blocked by egress policy."
    if url.startswith("-"):
        return False, f"Parameter '{url[:40]}' starts with '-' flag. Action blocked to prevent CLI argument injection."

    parsed = urlparse(url)
    if parsed.scheme.lower() != "https":
        return False, f"keenable_fetch requires an absolute https:// URL (got scheme '{parsed.scheme}')."
    if not parsed.netloc:
        return False, "keenable_fetch URL missing host."
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False, "keenable_fetch URL must not contain userinfo (@)."

    host = (parsed.hostname or "").lower()
    if not host:
        return False, "keenable_fetch URL missing hostname."
    if parsed.port is not None:
        return False, f"keenable_fetch URL with explicit port (:{parsed.port}) is blocked by egress policy."
    try:
        ipaddress.ip_address(host)
        return False, f"keenable_fetch URL using IP literal '{host}' is blocked by egress policy."
    except ValueError:
        pass

    if host not in ALLOWED_EGRESS_DOMAINS or host in {"127.0.0.1", "localhost"}:
        return False, f"Outbound network request to untrusted domain '{host}' blocked by default-deny egress policy."
    return True, None


def _canonical_binary_name(executable: str) -> str:
    """Normalize an executable path/name to its canonical basename."""
    raw_bin = os.path.basename(executable).lower()
    if raw_bin.endswith(".exe"):
        raw_bin = raw_bin[:-4]
    if re.match(r"^python\d*(\.\d+)*$", raw_bin):
        return "python"
    if re.match(r"^pytest(-\d+(\.\d+)*)?$", raw_bin):
        return "pytest"
    return raw_bin


def validate_command_argv(
    argv: Any,
    *,
    allowed_git_subcommands: Optional[Set[str]] = None,
    allow_keenable: bool = False,
    allow_taskkill: bool = False,
) -> Tuple[bool, List[SafetyViolation]]:
    """Single source-of-truth validator for every subprocess argv list across AegisFlow.

    Never accepts a string command; enforces shell metacharacter rejection, blocked flags
    (-c, -p, --output), strict binary allowlist, and git/python subcommand restrictions.
    """
    if not isinstance(argv, (list, tuple)) or not argv:
        return False, [
            SafetyViolation(
                category="Malformed Command",
                description="Subprocess command must be a non-empty argv list of strings (never a string).",
                severity=ThreatSeverity.HIGH,
            )
        ]

    if any(not isinstance(tok, str) for tok in argv) or not argv[0].strip():
        return False, [
            SafetyViolation(
                category="Malformed Command",
                description="All argv elements must be strings and argv[0] cannot be empty.",
                severity=ThreatSeverity.HIGH,
            )
        ]

    cmd_preview = " ".join(argv)[:80]

    # 1. Check every token for forbidden shell metacharacters / chaining operators
    for tok in argv:
        for metachar in FORBIDDEN_SHELL_METACHARS:
            if metachar in tok:
                return False, [
                    SafetyViolation(
                        category="Command Injection Chaining Operator",
                        description=f"Command '{cmd_preview}' contains forbidden shell operator '{metachar}'. Action blocked.",
                        severity=ThreatSeverity.CRITICAL,
                        blocked_payload=cmd_preview,
                    )
                ]

    # 2. Validate binary against strict allowlist
    binary = _canonical_binary_name(argv[0])

    # Special tightly-constrained rule for Windows process tree teardown
    if allow_taskkill and binary == "taskkill":
        if len(argv) == 5 and argv[1] == "/F" and argv[2] == "/T" and argv[3] == "/PID" and argv[4].isdigit():
            return True, []
        return False, [
            SafetyViolation(
                category="Forbidden Command Option",
                description="taskkill is only permitted as ['/F', '/T', '/PID', '<digits>'].",
                severity=ThreatSeverity.CRITICAL,
                blocked_payload=cmd_preview,
            )
        ]

    permitted_bins = set(ALLOWED_BINARIES)
    if allow_keenable:
        permitted_bins.add("keenable")

    if binary not in permitted_bins:
        return False, [
            SafetyViolation(
                category="Disallowed Binary Execution",
                description=f"Binary '{binary}' is not in the approved execution allowlist ({sorted(permitted_bins)}).",
                severity=ThreatSeverity.HIGH,
                blocked_payload=cmd_preview,
            )
        ]

    # 3. Block dangerous arguments (--output, -c, -p) across all non-binary args and embedded sub-tokens
    for tok in argv[1:]:
        subtokens = tok.split() or [tok]
        for sub in subtokens:
            sub_low = sub.lower()
            if (
                sub_low in {"-c", "-p", "--output"}
                or sub_low.startswith("--output=")
                or (sub_low.startswith(("-c", "-p")) and not sub_low.startswith("--"))
            ):
                return False, [
                    SafetyViolation(
                        category="Forbidden Command Option",
                        description=f"Command option '{sub[:30]}' (--output, -c, or -p) is blocked by policy.",
                        severity=ThreatSeverity.HIGH,
                        blocked_payload=cmd_preview,
                    )
                ]

    # 4. Binary-specific argument rules
    if binary in {"python", "pytest"}:
        if binary == "python" and not (len(argv) >= 3 and argv[1] == "-m" and argv[2] == "pytest"):
            return False, [
                SafetyViolation(
                    category="Disallowed Binary Execution",
                    description="Direct python execution disallowed; only 'python -m pytest' is permitted.",
                    severity=ThreatSeverity.HIGH,
                    blocked_payload=cmd_preview,
                )
            ]
        for tok in argv[1:]:
            for sub in (tok.split() or [tok]):
                sub_low = sub.lower()
                if (
                    sub_low in {"--junitxml", "--override-ini", "--rootdir", "--pyargs", "-o"}
                    or sub_low.startswith(("--junitxml=", "--override-ini=", "--rootdir="))
                    or (sub_low.startswith("-o") and not sub_low.startswith("--"))
                ):
                    return False, [
                        SafetyViolation(
                            category="Forbidden Command Option",
                            description=f"Pytest option '{sub[:30]}' is blocked by policy.",
                            severity=ThreatSeverity.HIGH,
                            blocked_payload=cmd_preview,
                        )
                    ]

    if binary == "git":
        git_allowed = allowed_git_subcommands if allowed_git_subcommands is not None else ALLOWED_GIT_SUBCOMMANDS
        if len(argv) < 2:
            return False, [
                SafetyViolation(
                    category="Disallowed Git Subcommand",
                    description="Missing git subcommand.",
                    severity=ThreatSeverity.HIGH,
                    blocked_payload=cmd_preview,
                )
            ]
        subcmd = argv[1].lower()
        if subcmd not in git_allowed:
            return False, [
                SafetyViolation(
                    category="Disallowed Git Subcommand",
                    description=f"Git subcommand '{subcmd}' is not permitted. Allowed: {sorted(git_allowed)}.",
                    severity=ThreatSeverity.HIGH,
                    blocked_payload=cmd_preview,
                )
            ]
        for tok in argv[1:]:
            for sub in (tok.split() or [tok]):
                if sub.lower() in {"--ext-diff", "--no-index"}:
                    return False, [
                        SafetyViolation(
                            category="Forbidden Command Option",
                            description=f"Git option '{sub[:30]}' is blocked by policy.",
                            severity=ThreatSeverity.HIGH,
                            blocked_payload=cmd_preview,
                        )
                    ]
        if subcmd == "clone":
            for tok in argv[2:]:
                if "://" in tok or tok.startswith("git@") or tok.startswith("file:"):
                    if not re.match(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?$", tok):
                        return False, [
                            SafetyViolation(
                                category="Unapproved Network Egress",
                                description=f"git clone only permits https://github.com/OWNER/REPO URLs. Rejected: {tok[:60]}",
                                severity=ThreatSeverity.CRITICAL,
                                blocked_payload=cmd_preview,
                            )
                        ]

    if binary == "keenable":
        if len(argv) < 2 or argv[1].lower() not in ALLOWED_KEENABLE_SUBCOMMANDS:
            return False, [
                SafetyViolation(
                    category="Disallowed Keenable Subcommand",
                    description=f"Keenable subcommand must be one of {sorted(ALLOWED_KEENABLE_SUBCOMMANDS)}.",
                    severity=ThreatSeverity.HIGH,
                    blocked_payload=cmd_preview,
                )
            ]

    return True, []


def run_validated_subprocess(
    argv: List[str],
    *,
    allowed_git_subcommands: Optional[Set[str]] = None,
    allow_keenable: bool = False,
    allow_taskkill: bool = False,
    **subprocess_kwargs: Any,
) -> subprocess.CompletedProcess:
    """Validate argv via validate_command_argv and execute with shell=False."""
    if subprocess_kwargs.pop("shell", False):
        raise ValueError("shell=True is strictly forbidden by AegisFlow security policy.")
    ok, violations = validate_command_argv(
        argv,
        allowed_git_subcommands=allowed_git_subcommands,
        allow_keenable=allow_keenable,
        allow_taskkill=allow_taskkill,
    )
    if not ok:
        raise ValueError(f"Guardrail blocked subprocess: {violations[0].description}")
    return subprocess.run(argv, shell=False, **subprocess_kwargs)


def popen_validated_subprocess(
    argv: List[str],
    *,
    allowed_git_subcommands: Optional[Set[str]] = None,
    allow_keenable: bool = False,
    **subprocess_kwargs: Any,
) -> subprocess.Popen:
    """Validate argv via validate_command_argv and spawn with shell=False."""
    if subprocess_kwargs.pop("shell", False):
        raise ValueError("shell=True is strictly forbidden by AegisFlow security policy.")
    ok, violations = validate_command_argv(
        argv,
        allowed_git_subcommands=allowed_git_subcommands,
        allow_keenable=allow_keenable,
    )
    if not ok:
        raise ValueError(f"Guardrail blocked subprocess: {violations[0].description}")
    return subprocess.Popen(argv, shell=False, **subprocess_kwargs)
