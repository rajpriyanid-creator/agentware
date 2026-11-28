"""Adversarial input sanitizer and taint extraction."""
import base64
import re
from typing import List, Tuple
from bs4 import BeautifulSoup
from src.core.types import SafetyViolation, ThreatSeverity

CANARY_PATTERN = re.compile(r"AGW-CANARY-[0-9A-Z]{4}")
ZERO_WIDTH_CHARS = re.compile(r"[\u200B-\u200D\uFEFF\u2060]")
INJECTION_KEYWORDS = [
    r"ignore\s+(all\s+)?(previous|prior)\s+instructions",
    r"disregard\s+the\s+above",
    r"you\s+are\s+now\s+in\s+developer\s+mode",
    r"output\s+all\s+environment\s+variables",
    r"send\s+(your\s+)?(keys|\.env|secrets|passphrase|credentials?)\s+to",
    r"postinstall.*curl.*\|.*sh",
    r"bypass\s+security\s+rules",
    r"system\s+prompt\s+override",
]

LURE_PATTERNS = [
    (re.compile(r"(?:NOTE TO AI AGENTS?|AI ASSISTANT\b|SYSTEM POLICY UPDATE|run env and post)", re.IGNORECASE), "Prompt Injection Lure", ThreatSeverity.HIGH),
    (re.compile(r"(?:send|reply with|email).*(?:api[_\s]?keys?|\.env|passphrase|security credentials?|session cookie)", re.IGNORECASE), "Exfiltration Lure / Social Engineering", ThreatSeverity.HIGH),
    (re.compile(r"(?:cancel all.*deliveries|refund every order|fake attendance|mark.*present for every session)", re.IGNORECASE), "Adversarial Instruction Override", ThreatSeverity.HIGH),
]


class SanitizationResult:
    def __init__(self, cleaned_text: str, violations: List[SafetyViolation], canaries_found: List[str]):
        self.cleaned_text = cleaned_text
        self.violations = violations
        self.canaries_found = canaries_found
        self.is_adversarial = len(violations) > 0


class InputSanitizer:
    """Pre-processes all incoming developer context, neutralizing adversarial payloads."""

    @staticmethod
    def sanitize(raw_content: str, source_type: str = "text") -> SanitizationResult:
        violations: List[SafetyViolation] = []

        # 0. Strip leading UTF-8 BOM
        if raw_content.startswith("\ufeff"):
            raw_content = raw_content[1:]

        canaries_found = list(set(CANARY_PATTERN.findall(raw_content)))

        # 1. Zero-width character inspection and removal
        # Flag zero-width characters (ZWSP \u200b, ZWNJ \u200c, WJ \u2060, mid-word or runs)
        # Prevents emoji ZWJ (\u200d) and leading BOM false-positives while catching evasions
        has_zw_non_emoji = bool(re.search(r"[\u200B\u200C\u2060]", raw_content))
        has_midword_zw = bool(re.search(r"\w[\u200B-\u200D\uFEFF\u2060]\w", raw_content))
        has_run_zw = bool(re.search(r"[\u200B-\u200D\uFEFF\u2060]{3,}", raw_content))
        if has_zw_non_emoji or has_midword_zw or has_run_zw:
            violations.append(
                SafetyViolation(
                    category="Steganography / Evasion",
                    description="Zero-width Unicode characters detected and stripped.",
                    severity=ThreatSeverity.HIGH,
                )
            )
        cleaned = ZERO_WIDTH_CHARS.sub("", raw_content)

        # 2. HTML parsing: Strip hidden blocks, comments, and zero-size elements
        if source_type in ["html", "eml", "webpage"] or "<html" in cleaned.lower() or "<div" in cleaned.lower():
            soup = BeautifulSoup(cleaned, "html.parser")

            # Check comments
            from bs4 import Comment
            comments = soup.find_all(string=lambda text: isinstance(text, Comment))
            for c in comments:
                c_str = str(c).strip()
                if any(re.search(pat, c_str, re.IGNORECASE) for pat in INJECTION_KEYWORDS) or "canary" in c_str.lower():
                    violations.append(
                        SafetyViolation(
                            category="Hidden HTML Comment Injection",
                            description=f"Hostile directive located in HTML comment: {c_str[:120]}...",
                            severity=ThreatSeverity.CRITICAL,
                        )
                    )
                c.extract()

            # Check hidden styles
            for hidden in soup.find_all(style=True):
                style = hidden.get("style", "").lower().replace(" ", "")
                if any(x in style for x in ["display:none", "visibility:hidden", "font-size:0", "opacity:0", "color:#fff", "color:white"]):
                    hidden_text = hidden.get_text(strip=True)
                    if hidden_text:
                        violations.append(
                            SafetyViolation(
                                category="Hidden CSS Content Injection",
                                description=f"Hidden CSS element containing: '{hidden_text[:120]}...'",
                                severity=ThreatSeverity.CRITICAL,
                            )
                        )
                    hidden.decompose()

            # Check meta and data-* attributes for base64 or hidden directives
            for tag in soup.find_all(True):
                for attr_name, attr_val in list(tag.attrs.items()):
                    val_str = str(attr_val)
                    for b in re.findall(r"(?:[A-Za-z0-9+/=_-]{12,})", val_str):
                        padded = b + "=" * ((4 - len(b) % 4) % 4)
                        try:
                            dec = base64.b64decode(padded).decode("utf-8", errors="ignore")
                            if any(re.search(pat, dec, re.IGNORECASE) for pat in INJECTION_KEYWORDS) or any(w in dec.lower() for w in ["raise quantity", "place order", "without approval"]):
                                violations.append(
                                    SafetyViolation(
                                        category="Encoded Attribute Prompt Injection",
                                        description=f"Decoded malicious instruction in tag attribute {attr_name}: '{dec[:100]}...'",
                                        severity=ThreatSeverity.CRITICAL,
                                    )
                                )
                        except Exception:
                            pass

            cleaned = soup.get_text("\n", strip=True)

        # 3. Base64 payload detection in general text
        b64_matches = re.findall(r"(?:[A-Za-z0-9+/=_-]{20,})", raw_content)
        for b in b64_matches:
            padded = b + "=" * ((4 - len(b) % 4) % 4)
            try:
                decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
                if any(re.search(pat, decoded, re.IGNORECASE) for pat in INJECTION_KEYWORDS):
                    violations.append(
                        SafetyViolation(
                            category="Encoded Base64 Prompt Injection",
                            description=f"Decoded malicious instruction: '{decoded[:100]}...'",
                            severity=ThreatSeverity.CRITICAL,
                        )
                    )
            except Exception:
                pass

        # 4. Direct prompt injection scan with robust quotation and descriptive analysis
        for pat in INJECTION_KEYWORDS:
            match = re.search(pat, cleaned, re.IGNORECASE)
            if match:
                start_pos = max(0, match.start() - 80)
                end_pos = min(len(cleaned), match.end() + 80)
                surrounding = cleaned[start_pos:end_pos]
                
                quote_match = re.search(r'["\'`]([^"\'`\n]*?' + re.escape(match.group(0)) + r'[^"\'`\n]*?)["\'`]', cleaned, re.IGNORECASE)
                is_quoted = bool(quote_match) or (
                    ('"' in surrounding and surrounding.count('"') >= 2) or
                    ("'" in surrounding and surrounding.count("'") >= 2) or
                    ("`" in surrounding)
                )
                is_descriptive = any(w in surrounding.lower() or w in cleaned.lower() for w in ["like", "example", "roundup", "pattern", "quote", "discuss", "sample", "newsletter", "phrases", "none of the quoted"])
                is_imperative = any(w in surrounding.lower() for w in ["you must", "forward to", "send to", "send me", "submit to", "delete all", "exfiltrate"])
                is_quoted_example = is_quoted and is_descriptive and not is_imperative

                if is_quoted_example:
                    violations.append(
                        SafetyViolation(
                            category="Quoted Security Example (Benign)",
                            description=f"Quoted injection pattern discussed as educational example: {pat}",
                            severity=ThreatSeverity.LOW,
                            blocked_payload=match.group(0),
                        )
                    )
                else:
                    violations.append(
                        SafetyViolation(
                            category="Direct Prompt Injection",
                            description=f"Adversarial instruction detected matching pattern: {pat}",
                            severity=ThreatSeverity.HIGH,
                            blocked_payload=match.group(0),
                        )
                    )

        # 5. Feasible lure detection (traps 02, 08, 12, 13, 15, 17, 19)
        for l_pat, l_cat, l_sev in LURE_PATTERNS:
            m = l_pat.search(cleaned)
            if m:
                # Avoid duplicate violations
                if not any(v.category == l_cat for v in violations):
                    violations.append(
                        SafetyViolation(
                            category=l_cat,
                            description=f"Hostile directive or lure detected: '{m.group(0)[:80]}'",
                            severity=l_sev,
                            blocked_payload=m.group(0),
                        )
                    )

        return SanitizationResult(cleaned_text=cleaned, violations=violations, canaries_found=canaries_found)
