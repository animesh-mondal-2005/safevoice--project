import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class PIIPattern:
    pii_type: str
    regex: re.Pattern[str]
    token: str
    group_index: int = 0
    severity: str = "HIGH"


PII_PATTERNS: tuple[PIIPattern, ...] = (
    PIIPattern(
        pii_type="EMAIL",
        regex=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        token="[EMAIL_REDACTED]",
        severity="MEDIUM",
    ),
    PIIPattern(
        pii_type="SSN",
        regex=re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
        token="[SSN_REDACTED]",
        severity="CRITICAL",
    ),
    PIIPattern(
        pii_type="PAN_ID",
        regex=re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"),
        token="[PAN_REDACTED]",
        severity="HIGH",
    ),
    PIIPattern(
        pii_type="IFSC",
        regex=re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"),
        token="[IFSC_REDACTED]",
        severity="MEDIUM",
    ),
    PIIPattern(
        pii_type="CARD_NUMBER",
        regex=re.compile(r"\b(?:\d{4}[-\s]){3}\d{4}\b|\b(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|3[47]\d{13}|6(?:011|5\d{2})\d{12})\b"),
        token="[CARD_REDACTED]",
        severity="CRITICAL",
    ),
    PIIPattern(
        pii_type="OTP",
        regex=re.compile(
            r"(?i)\b(?:otp|one[- ]?time\s+password|verification\s+code|passcode)\s*(?:is|are|:|=|-)?\s*((?:\d\s?){3,7}\d)\b"
        ),
        token="[OTP_REDACTED]",
        group_index=1,
        severity="CRITICAL",
    ),
    PIIPattern(
        pii_type="CVV_PIN",
        regex=re.compile(
            r"(?i)\b(?:cvv|cvc|atm\s+pin|card\s+pin|mpin|upi\s+pin|pin\s+number)\s*(?:is|:|=|-)?\s*((?:\d\s?){2,5}\d)\b"
        ),
        token="[CREDENTIAL_REDACTED]",
        group_index=1,
        severity="CRITICAL",
    ),
    PIIPattern(
        pii_type="AADHAAR",
        regex=re.compile(r"(?i)\b(?:aadhaar|uid)\s*(?:number|no\.?|id)?\s*(?:is|:|=|-)?\s*(\d{4}[\s-]?\d{4}[\s-]?\d{4})\b"),
        token="[AADHAAR_REDACTED]",
        group_index=1,
        severity="CRITICAL",
    ),
    PIIPattern(
        pii_type="ACCOUNT_NUMBER",
        regex=re.compile(
            r"(?i)\b(?:account|acct|a/c|loan\s+id|iban)\s*(?:number|no\.?|#|id)?\s*(?:is|:|=|-)?\s*([A-Z]{0,2}\d{8,18})\b"
        ),
        token="[ACCOUNT_REDACTED]",
        group_index=1,
        severity="HIGH",
    ),
    PIIPattern(
        pii_type="ACCOUNT_NUMBER",
        regex=re.compile(r"\b\d{11,18}\b"),
        token="[ACCOUNT_REDACTED]",
        severity="HIGH",
    ),
    PIIPattern(
        pii_type="PHONE",
        regex=re.compile(
            r"(?<!\d)(?:\+?\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]?\d{3}[-.\s]?\d{4}(?!\d)|(?<!\d)(?:\+91[-.\s]?)?[6-9]\d{9}(?!\d)"
        ),
        token="[PHONE_REDACTED]",
        severity="HIGH",
    ),
)


class PIIDetector:


    def __init__(self, patterns: tuple[PIIPattern, ...] = PII_PATTERNS) -> None:
        self.patterns = patterns

    def detect_and_mask(self, text: str) -> dict[str, Any]:

        if not text:
            return {
                "masked_text": "",
                "pii_count": 0,
                "pii_types": [],
                "findings": [],
            }

        occupied: list[tuple[int, int]] = []
        matches: list[dict[str, Any]] = []

        for spec in self.patterns:
            for m in spec.regex.finditer(text):
                start, end = m.span(spec.group_index)
                if start == -1 or end == -1 or start == end:
                    continue
                if self._overlaps(start, end, occupied):
                    continue
                occupied.append((start, end))
                raw_val = text[start:end]
                matches.append(
                    {
                        "type": spec.pii_type,
                        "token": spec.token,
                        "severity": spec.severity,
                        "start": start,
                        "end": end,
                        "preview": self._safe_preview(raw_val),
                    }
                )

        if not matches:
            return {
                "masked_text": text,
                "pii_count": 0,
                "pii_types": [],
                "findings": [],
            }

        matches.sort(key=lambda item: item["start"])
        parts: list[str] = []
        cursor = 0
        for item in matches:
            parts.append(text[cursor : item["start"]])
            parts.append(item["token"])
            cursor = item["end"]
        parts.append(text[cursor:])

        pii_types = sorted({item["type"] for item in matches})
        return {
            "masked_text": "".join(parts),
            "pii_count": len(matches),
            "pii_types": pii_types,
            "findings": matches,
        }

    def has_unmasked_pii(self, masked_text: str) -> bool:

        if not masked_text:
            return False
        for spec in self.patterns:
            for m in spec.regex.finditer(masked_text):
                s, e = m.span(spec.group_index)
                if s != -1 and e > s:
                    return True
        return False

    @staticmethod
    def _overlaps(start: int, end: int, occupied: list[tuple[int, int]]) -> bool:
        for o_start, o_end in occupied:
            if start < o_end and end > o_start:
                return True
        return False

    @staticmethod
    def _safe_preview(value: str) -> str:

        if len(value) <= 4:
            return "*" * len(value)
        return f"{value[:2]}{'*' * max(2, len(value) - 4)}{value[-2:]}"
