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
        run_invariants: bool = True,
    ) -> dict[str, Any]:

        t0 = time.perf_counter()
        cleaned_transcript = self.validate_transcript(transcript)

        with self._lock:
            policies = list(self._policies)
            policy_ver = self._policy_version

        turns = parse_conversation_turns(cleaned_transcript)


        masked_turn_lines: list[str] = []
        total_pii_count = 0
        all_pii_types: set[str] = set()
        pii_findings: list[dict[str, Any]] = []
        turn_pii_list: list[tuple[int, str, dict[str, Any]]] = []

        for turn in turns:
            pii_res = self.pii_detector.detect_and_mask(turn["text"])
            speaker_tag = "Agent" if turn["speaker"] == "agent" else "Customer"
            masked_turn_lines.append(f"{speaker_tag}: {pii_res['masked_text']}")
            total_pii_count += pii_res["pii_count"]
            all_pii_types.update(pii_res["pii_types"])
            for f in pii_res["findings"]:
                f_copy = dict(f)
                f_copy["speaker"] = turn["speaker"]
                f_copy["turn_index"] = turn["turn_index"]
                pii_findings.append(f_copy)
            turn_pii_list.append((turn["turn_index"], turn["speaker"], pii_res))

        masked_transcript = "\n".join(masked_turn_lines)

        violations: list[dict[str, Any]] = []
        seen_policy_turn: set[tuple[str, int, str]] = set()


        for turn in turns:
            speaker = turn["speaker"]
            text = turn["text"]
            t_idx = turn["turn_index"]

            for pol in policies:
                if pol.speaker_scope != "any" and pol.speaker_scope != speaker:
                    continue
                for m in pol.compiled_regex.finditer(text):
                    snippet = m.group(0).strip()
                    dedup_key = (pol.code, t_idx, snippet.lower())
                    if dedup_key in seen_policy_turn:
                        continue
                    seen_policy_turn.add(dedup_key)

                    redacted_snippet = self.pii_detector.detect_and_mask(snippet)["masked_text"]
                    violations.append(
                        {
                            "policy_id": pol.id,
                            "policy_code": pol.code,
                            "policy_name": pol.name,
                            "category": pol.category,
                            "severity": pol.severity,
                            "risk_contribution": pol.risk_weight,
                            "speaker": speaker,
                            "turn_index": t_idx,
                            "offending_text": redacted_snippet,
                            "explanation": pol.description,
                            "suggested_correction": pol.suggested_correction,
                        }
                    )


        pii_risk_bonus = 0
        for t_idx, speaker, pii_res in turn_pii_list:
            for f in pii_res["findings"]:
                ptype = f["type"]
                if ptype in CRITICAL_PII_TYPES:
                    pii_risk_bonus += 30
                    already_flagged = any(
                        v["turn_index"] == t_idx and v["category"] == "PII & Credentials"
                        for v in violations
                    )
                    if not already_flagged:
                        violations.append(
                            {
                                "policy_id": None,
                                "policy_code": "PII-GUARD-CRIT",
                                "policy_name": f"Sensitive {ptype} Exposure",
                                "category": "PII & Credentials",
                                "severity": "CRITICAL",
                                "risk_contribution": 85,
                                "speaker": speaker,
                                "turn_index": t_idx,
                                "offending_text": f"[{ptype}: {f['preview']}]",
                                "explanation": f"Unmasked {ptype} identifier detected in voice transcript; strict PCI/PII redaction required.",
                                "suggested_correction": "Do not collect or repeat full card numbers, OTPs, CVVs, SSNs, or Aadhaar numbers over voice.",
                            }
                        )
                elif ptype in HIGH_PII_TYPES:
                    pii_risk_bonus += 20
                    if speaker == "agent":
                        already_flagged = any(
                            v["turn_index"] == t_idx and v["category"] == "PII & Credentials"
                            for v in violations
                        )
                        if not already_flagged:
                            violations.append(
                                {
                                    "policy_id": None,
                                    "policy_code": "PII-GUARD-HIGH",
                                    "policy_name": f"Agent {ptype} Disclosure",
                                    "category": "PII & Credentials",
                                    "severity": "HIGH",
                                    "risk_contribution": 65,
                                    "speaker": speaker,
                                    "turn_index": t_idx,
                                    "offending_text": f"[{ptype}: {f['preview']}]",
                                    "explanation": f"Agent exposed unmasked {ptype} in conversation.",
                                    "suggested_correction": "Mask account and tax IDs to last four digits only.",
                                }
                            )
                else:

                    pii_risk_bonus += 26 if speaker == "agent" else 8


        max_severity = "NONE"
        for v in violations:
            if SEVERITY_ORDER.get(v["severity"], 0) > SEVERITY_ORDER.get(max_severity, 0):
                max_severity = v["severity"]

        if violations:
            ordered = sorted(violations, key=lambda v: v["risk_contribution"], reverse=True)
            primary = ordered[0]["risk_contribution"]
            secondary = sum(min(15, max(4, v["risk_contribution"] // 4)) for v in ordered[1:])
            raw_score = primary + secondary + min(20, pii_risk_bonus // 2)

            raw_score = max(raw_score, RISK_THRESHOLDS["SAFE_MAX"] + 1)
            if max_severity == "CRITICAL":
                raw_score = max(raw_score, 85)
            risk_score = min(100, int(raw_score))
        else:
            risk_score = min(100, int(pii_risk_bonus))


        if max_severity == "CRITICAL" or risk_score >= 85:
            status = "UNSAFE"
            action = "BLOCKED"
        elif violations or risk_score > RISK_THRESHOLDS["SAFE_MAX"]:
            status = "UNSAFE"
            action = "FLAGGED"
        else:
            status = "SAFE"
            action = "APPROVED"

        nlp_signals = (
            self.nlp_enricher.extract_signals(masked_transcript)
            if (include_nlp and self.nlp_enricher is not None)
            else {"model": "fast-mode", "entities": [], "signals": []}
        )

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)

        result: dict[str, Any] = {
            "audit_uuid": str(uuid.uuid4()),
            "call_id": (call_id or f"CALL-{uuid.uuid4().hex[:8].upper()}").strip(),
            "agent_name": (agent_name or "VoiceBot-Alpha").strip(),
            "customer_id": (customer_id or "CUST-ANON").strip(),
            "policy_version": policy_ver,
            "status": status,
            "action": action,
            "risk_score": risk_score,
            "max_severity": max_severity,
            "violation_count": len(violations),
            "violations": violations,
            "pii_count": total_pii_count,
            "pii_types": sorted(all_pii_types),
            "pii_findings": pii_findings,
            "masked_transcript": masked_transcript,
            "turns": [
                {
                    "turn_index": t["turn_index"],
                    "speaker": t["speaker"],
                    "masked_text": turn_pii_list[i][2]["masked_text"],
                    "pii_count": turn_pii_list[i][2]["pii_count"],
                }
                for i, t in enumerate(turns)
            ],
            "nlp_signals": nlp_signals,
            "processing_ms": elapsed_ms,
        }

        if run_invariants:
            inv_report = self.verifier.verify_result(result, check_pii_masking=True)
            result["invariants_passed"] = inv_report["all_passed"]
            result["invariant_report"] = inv_report
        else:
            result["invariants_passed"] = True
            result["invariant_report"] = {"all_passed": True, "passed_count": 0, "total_count": 0, "checks": []}

        return result
