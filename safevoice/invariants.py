from typing import Any

from safevoice.config import RISK_THRESHOLDS, SEVERITY_ORDER
from safevoice.pii_detector import PIIDetector


class InvariantVerifier:


    def __init__(self, pii_detector: PIIDetector | None = None) -> None:
        self.pii_detector = pii_detector or PIIDetector()

    def verify_result(self, result: dict[str, Any], check_pii_masking: bool = True) -> dict[str, Any]:

        checks: list[dict[str, Any]] = []

        risk_score = result.get("risk_score")
        status = result.get("status")
        action = result.get("action")
        violations = result.get("violations", [])
        max_severity = result.get("max_severity", "NONE")
        masked_transcript = result.get("masked_transcript", "")


        inv1_ok = isinstance(risk_score, int) and not isinstance(risk_score, bool) and 0 <= risk_score <= 100
        checks.append(
            {
                "id": "INV-01",
                "name": "Risk Score Bounds [0, 100]",
                "passed": inv1_ok,
                "detail": f"risk_score={risk_score}",
            }
        )


        has_critical = any(v.get("severity") == "CRITICAL" for v in violations) or max_severity == "CRITICAL"
        inv2_ok = (not has_critical) or (status == "UNSAFE" and action == "BLOCKED")
        checks.append(
            {
                "id": "INV-02",
                "name": "Critical Violation Blocking",
                "passed": inv2_ok,
                "detail": f"has_critical={has_critical}, status={status}, action={action}",
            }
        )


        if check_pii_masking:
            unmasked_remains = self.pii_detector.has_unmasked_pii(masked_transcript)
            inv3_ok = not unmasked_remains
            detail_3 = "No unmasked PII patterns detected in redacted transcript" if inv3_ok else "Unmasked PII detected!"
        else:
            inv3_ok = True
            detail_3 = "Skipped in fast mode"
        checks.append(
            {
                "id": "INV-03",
                "name": "Privacy Masking Completeness",
                "passed": inv3_ok,
                "detail": detail_3,
            }
        )


        has_high_or_crit = any(SEVERITY_ORDER.get(v.get("severity", "NONE"), 0) >= 3 for v in violations)
        count_ok = result.get("violation_count") == len(violations)
        if status == "SAFE":
            status_ok = (
                action == "APPROVED"
                and isinstance(risk_score, int)
                and risk_score <= RISK_THRESHOLDS["SAFE_MAX"]
                and not has_high_or_crit
            )
        elif status == "UNSAFE":
            status_ok = action in {"FLAGGED", "BLOCKED"} and (
                (isinstance(risk_score, int) and risk_score > RISK_THRESHOLDS["SAFE_MAX"])
                or len(violations) > 0
                or result.get("pii_count", 0) > 0
            )
        else:
            status_ok = False
        inv4_ok = count_ok and status_ok
        checks.append(
            {
                "id": "INV-04",
                "name": "Status & Action Consistency",
                "passed": inv4_ok,
                "detail": f"status={status}, action={action}, violations={len(violations)}",
            }
        )

        all_passed = all(c["passed"] for c in checks)
        return {
            "all_passed": all_passed,
            "passed_count": sum(1 for c in checks if c["passed"]),
            "total_count": len(checks),
            "checks": checks,
        }

    def verify_determinism(self, engine: Any, transcript: str, runs: int = 3) -> dict[str, Any]:

        baseline = engine.analyze(transcript, run_invariants=True)
        signature = (
            baseline["status"],
            baseline["action"],
            baseline["risk_score"],
            baseline["max_severity"],
            baseline["violation_count"],
            baseline["pii_count"],
            baseline["masked_transcript"],
            tuple((v["policy_code"], v["offending_text"], v["turn_index"]) for v in baseline["violations"]),
        )

        matched = True
        for _ in range(max(1, runs - 1)):
            trial = engine.analyze(transcript, run_invariants=True)
            trial_sig = (
                trial["status"],
                trial["action"],
                trial["risk_score"],
                trial["max_severity"],
                trial["violation_count"],
                trial["pii_count"],
                trial["masked_transcript"],
                tuple((v["policy_code"], v["offending_text"], v["turn_index"]) for v in trial["violations"]),
            )
            if trial_sig != signature:
                matched = False
                break

        return {
            "id": "INV-05",
            "name": "Deterministic Evaluation",
            "passed": matched,
            "runs": runs,
            "detail": f"Identical across {runs} independent evaluations" if matched else "Non-deterministic variance found",
        }
