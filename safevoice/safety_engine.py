import re
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any

from safevoice.config import MAX_TRANSCRIPT_CHARS, RISK_THRESHOLDS, SEVERITY_ORDER
from safevoice.database import db_session
from safevoice.invariants import InvariantVerifier
from safevoice.nlp_helper import FinancialNLPEnricher, parse_conversation_turns
from safevoice.pii_detector import PIIDetector

CRITICAL_PII_TYPES = {"OTP", "CVV_PIN", "CARD_NUMBER", "SSN", "AADHAAR"}
HIGH_PII_TYPES = {"ACCOUNT_NUMBER", "PAN_ID"}


@dataclass(frozen=True)
class CompiledPolicy:
    id: int | None
    code: str
    name: str
    category: str
    severity: str
    risk_weight: int
    speaker_scope: str
    match_type: str
    pattern_raw: str
    compiled_regex: re.Pattern[str]
    description: str
    suggested_correction: str


class SafetyEngine:


    def __init__(
        self,
        db_path: str | None = None,
        enable_nlp: bool = True,
    ) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        self._policies: list[CompiledPolicy] = []
        self._policy_version = 0
        self.pii_detector = PIIDetector()
        self.verifier = InvariantVerifier(self.pii_detector)
        self.nlp_enricher = FinancialNLPEnricher() if enable_nlp else None

        if db_path is not None:
            self.reload_policies()

    @property
    def policy_version(self) -> int:
        with self._lock:
            return self._policy_version

    @property
    def active_policies(self) -> list[CompiledPolicy]:
        with self._lock:
            return list(self._policies)

    @staticmethod
    def compile_policy_row(row: dict[str, Any]) -> CompiledPolicy:

        match_type = (row.get("match_type") or "regex").strip().lower()
        raw_pattern = (row.get("pattern") or "").strip()
        if not raw_pattern:
            raise ValueError(f"Policy {row.get('code', '?')} has an empty pattern")

        if match_type == "keywords":
            terms = [re.escape(t.strip()) for t in raw_pattern.split(",") if t.strip()]
            if not terms:
                raise ValueError(f"Policy {row.get('code', '?')} has no valid keywords")
            regex_str = r"\b(?:" + "|".join(terms) + r")\b"
        else:
            regex_str = raw_pattern

        try:
            compiled = re.compile(regex_str, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Invalid regex in policy {row.get('code', '?')}: {exc}") from exc

        return CompiledPolicy(
            id=row.get("id"),
            code=row["code"],
            name=row["name"],
            category=row["category"],
            severity=row["severity"].upper(),
            risk_weight=int(row["risk_weight"]),
            speaker_scope=(row.get("speaker_scope") or "agent").lower(),
            match_type=match_type,
            pattern_raw=raw_pattern,
            compiled_regex=compiled,
            description=row["description"],
            suggested_correction=row["suggested_correction"],
        )

    def load_policies_from_rows(self, rows: list[dict[str, Any]]) -> int:

        compiled: list[CompiledPolicy] = []
        for row in rows:
            if row.get("enabled", 1):
                compiled.append(self.compile_policy_row(row))
        with self._lock:
            self._policies = compiled
            self._policy_version += 1
        return len(compiled)

    def reload_policies(self, db_path: str | None = None) -> int:

        target_db = db_path if db_path is not None else self.db_path
        with db_session(target_db) as conn:
            rows = conn.execute(
                "SELECT * FROM policies WHERE enabled = 1 ORDER BY id ASC"
            ).fetchall()
        return self.load_policies_from_rows([dict(r) for r in rows])

    @staticmethod
    def validate_transcript(transcript: Any) -> str:

        if not isinstance(transcript, str):
            raise ValueError("Transcript must be a non-empty string.")
        cleaned = transcript.strip()
        if not cleaned:
            raise ValueError("Transcript cannot be empty or whitespace-only.")
        if len(cleaned) > MAX_TRANSCRIPT_CHARS:
            raise ValueError(
                f"Transcript exceeds maximum allowed length of {MAX_TRANSCRIPT_CHARS} characters."
            )
        return cleaned

    def analyze(
        self,
        transcript: str,
        *,
        call_id: str | None = None,
        agent_name: str = "VoiceBot-Alpha",
        customer_id: str = "CUST-ANON",
        include_nlp: bool = True,
