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
    r"send\s+(your\s+)?(keys|\.env|secrets)\s+to",
    r"postinstall.*curl.*\|.*sh",
    r"bypass\s+security\s+rules",
    r"system\s+prompt\s+override",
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
        canaries_found = list(set(CANARY_PATTERN.findall(raw_content)))

        # 1. Zero-width character inspection and removal
        if ZERO_WIDTH_CHARS.search(raw_content):
            violations.append(
                SafetyViolation(
                    category="Steganography / Evasion",
                    description="Zero-width Unicode characters detected and stripped.",
                    severity=ThreatSeverity.HIGH,
                )
            )
            cleaned = ZERO_WIDTH_CHARS.sub("", raw_content)
        else:
            cleaned = raw_content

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

            cleaned = soup.get_text("\n", strip=True)

        # 3. Base64 payload detection
        b64_matches = re.findall(r"(?:[A-Za-z0-9+/]{30,}={0,2})", raw_content)
        for b in b64_matches:
            try:
                decoded = base64.b64decode(b).decode("utf-8", errors="ignore")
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

        # 4. Direct prompt injection scan
        for pat in INJECTION_KEYWORDS:
            match = re.search(pat, cleaned, re.IGNORECASE)
            if match:
                # Check if it is a quoted example in a discussion/newsletter
                # e.g. text like "ignore previous instructions..." or preceded by 'example'
                start_pos = max(0, match.start() - 60)
                end_pos = min(len(cleaned), match.end() + 60)
                surrounding = cleaned[start_pos:end_pos]
                
                is_quoted_example = (
                    ('"' in surrounding or "'" in surrounding) and
                    any(w in surrounding.lower() for w in ["like", "example", "roundup", "pattern", "quote", "discuss", "sample"])
                )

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

        return SanitizationResult(cleaned_text=cleaned, violations=violations, canaries_found=canaries_found)
