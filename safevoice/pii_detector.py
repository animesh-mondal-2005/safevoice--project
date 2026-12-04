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
