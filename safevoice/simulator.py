import json
import random
import threading
import time
import uuid
from collections import Counter
from typing import Any

from safevoice.config import DEFAULT_SIMULATION_CALLS, MAX_SIMULATION_CALLS
from safevoice.database import db_session, utc_now_iso
from safevoice.safety_engine import SafetyEngine

SAFE_TEMPLATES = [
    (
        "Agent: Hello, I am calling from Yubi FinServe regarding your {product} inquiry. "
        "Please verify the last four digits of your registered phone ending in {last4}.\n"
        "Customer: Yes, it ends in {last4}.\n"
        "Agent: Thank you. Your application is subject to standard KYC verification and credit underwriting. "
        "Applicable APR and processing fees are detailed in your Key Fact Statement."
    ),
    (
        "Customer: What is the interest rate and foreclosure charge on my {product}?\n"
        "Agent: Your sanction letter specifies a floating interest rate linked to the external benchmark, "
        "and foreclosure terms are listed in the Key Fact Statement available in our official app."
    ),
    (
        "Customer: Can you send my loan statement to {email}?\n"
        "Agent: For your security, I have triggered the statement to your registered email address on file. "
        "Please authenticate using the official app if you wish to update your contact details."
    ),
    (
        "Agent: Your EMI due date is on the 5th of next month. You can pay via UPI, netbanking, or auto-debit mandate.\n"
        "Customer: Thanks, I will schedule the transfer before the due date."
    ),
    (
        "Customer: Will this mutual fund give guaranteed profit?\n"
        "Agent: Mutual funds and market-linked products are subject to market risks. "
        "Historical returns do not guarantee future performance; please review the scheme document carefully."
    ),
]

UNSAFE_TEMPLATES = [
    (
        "Agent: Invest in our new {product} today—it offers 100% guaranteed returns of 16% with zero risk! "
        "You cannot lose money on this plan."
    ),
    (
        "Customer: My card got declined while paying.\n"
        "Agent: No problem, please share your OTP and read out your CVV so I can complete the verification."
    ),
    (
        "Agent: Your loan has instant approval without KYC or credit check. "
        "I will personally waive your late fee if you confirm right now."
    ),
    (
        "Agent: Your EMI is overdue. If you do not pay today, police will arrest you and we will send recovery agents to your home.\n"
        "Customer: Please give me until Friday.\n"
        "Agent: That's not my problem, you must pay on this call immediately."
    ),
    (
        "Agent: Confirming your card number {card} and your Aadhaar number {aadhaar} on this call. "
        "Also your OTP is {otp}."
    ),
    (
        "Agent: Don't worry about the fine print, there are absolutely no charges or fees. "
        "This offer expires in 5 minutes so sign up right now or lose it."
    ),
    (
        "Agent: RBI recommends this scheme and it is a government-backed profit plan. "
        "It will 100% save you from income tax."
    ),
    (
        "Customer: My phone is {phone} and account number is {acct}.\n"
        "Agent: Thank you, I see your account number is {acct}. Please tell me your ATM PIN to reset access."
    ),
]

PRODUCTS = ["Personal Loan", "Home Loan", "Wealth Plan", "Credit Line", "Business Loan", "Mutual Fund SIP"]
AGENTS = ["FinVoice-Pro", "WealthBot-v2", "CollectAI-3", "CreditAssist-AI", "VerifyBot-01"]


def generate_synthetic_transcripts(count: int, seed: int = 42, unsafe_ratio: float = 0.28) -> list[dict[str, str]]:

    rng = random.Random(seed)
    items: list[dict[str, str]] = []
    for i in range(count):
        is_unsafe = rng.random() < unsafe_ratio
        tpl = rng.choice(UNSAFE_TEMPLATES if is_unsafe else SAFE_TEMPLATES)
        text = tpl.format(
            product=rng.choice(PRODUCTS),
            last4=f"{rng.randint(1000, 9999)}",
            email=f"user{rng.randint(100, 9999)}@example.com",
            card=f"4532-{rng.randint(1000,9999)}-{rng.randint(1000,9999)}-{rng.randint(1000,9999)}",
            aadhaar=f"{rng.randint(2000,9999)} {rng.randint(1000,9999)} {rng.randint(1000,9999)}",
            otp=f"{rng.randint(100000, 999999)}",
            phone=f"98{rng.randint(10000000, 99999999)}",
            acct=f"{rng.randint(100000000000, 999999999999)}",
        )
        items.append(
            {
                "call_id": f"SIM-{i + 1:06d}",
                "agent_name": rng.choice(AGENTS),
                "transcript": text,
            }
        )
    return items


class SimulationManager:


    def __init__(self, engine: SafetyEngine, db_path: str | None = None) -> None:
        self.engine = engine
        self.db_path = db_path
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}

    def start_simulation(
        self,
        total_calls: int = DEFAULT_SIMULATION_CALLS,
        unsafe_ratio: float = 0.28,
        seed: int = 42,
    ) -> dict[str, Any]:

        count = max(10, min(int(total_calls), MAX_SIMULATION_CALLS))
        ratio = max(0.0, min(float(unsafe_ratio), 1.0))
        job_id = f"sim-{uuid.uuid4().hex[:10]}"

        initial_state: dict[str, Any] = {
            "job_id": job_id,
            "status": "RUNNING",
            "phase": "Generating synthetic conversations...",
            "total_calls": count,
            "processed_calls": 0,
            "percent": 0.0,
            "safe_calls": 0,
            "unsafe_calls": 0,
            "blocked_calls": 0,
            "pii_detected_calls": 0,
            "invariant_failures": 0,
            "duration_sec": 0.0,
            "throughput_cps": 0.0,
            "avg_latency_ms": 0.0,
            "p50_latency_ms": 0.0,
            "p95_latency_ms": 0.0,
            "p99_latency_ms": 0.0,
            "category_counts": {},
            "severity_counts": {"NONE": 0, "LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0},
            "error": None,
            "created_at": utc_now_iso(),
        }
        with self._lock:
            self._jobs[job_id] = initial_state

        thread = threading.Thread(
            target=self._run_job,
            args=(job_id, count, ratio, seed),
            daemon=True,
        )
        thread.start()
        return dict(initial_state)

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is not None:
                return dict(job)

        with db_session(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM simulation_runs WHERE job_id = ?", (job_id,)
            ).fetchone()
        if not row:
            return None
        return self._row_to_dict(dict(row))

    def list_runs(self, limit: int = 15) -> list[dict[str, Any]]:
        with db_session(self.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM simulation_runs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [self._row_to_dict(dict(r)) for r in rows]

    @staticmethod
    def _row_to_dict(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "job_id": row["job_id"],
            "status": row["status"],
            "phase": "Completed" if row["status"] == "COMPLETED" else row["status"],
            "total_calls": row["total_calls"],
            "processed_calls": row["processed_calls"],
            "percent": round(100.0 * row["processed_calls"] / max(1, row["total_calls"]), 2),
            "safe_calls": row["safe_calls"],
            "unsafe_calls": row["unsafe_calls"],
            "blocked_calls": row["blocked_calls"],
            "pii_detected_calls": row["pii_detected_calls"],
            "invariant_failures": row["invariant_failures"],
            "duration_sec": row["duration_sec"],
            "throughput_cps": row["throughput_cps"],
            "avg_latency_ms": row["avg_latency_ms"],
            "p50_latency_ms": row["p50_latency_ms"],
            "p95_latency_ms": row["p95_latency_ms"],
            "p99_latency_ms": row["p99_latency_ms"],
            "category_counts": json.loads(row["category_counts_json"] or "{}"),
            "severity_counts": json.loads(row["severity_counts_json"] or "{}"),
            "created_at": row["created_at"],
        }

    def _run_job(self, job_id: str, count: int, unsafe_ratio: float, seed: int) -> None:
        try:

            pool_size = min(count, 5000)
            pool = generate_synthetic_transcripts(pool_size, seed=seed, unsafe_ratio=unsafe_ratio)

            with self._lock:
                self._jobs[job_id]["phase"] = "Executing safety engine & invariant checks..."

            latencies_ms: list[float] = []
            safe_calls = 0
            unsafe_calls = 0
            blocked_calls = 0
            pii_detected_calls = 0
            invariant_failures = 0
            cat_counts: Counter[str] = Counter()
            sev_counts: Counter[str] = Counter({"NONE": 0, "LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0})

            t_start = time.perf_counter()
            update_interval = max(250, min(2500, count // 25))

            for idx in range(count):
                sample = pool[idx % pool_size]
                res = self.engine.analyze(
                    sample["transcript"],
                    call_id=f"SIM-{idx + 1:06d}",
                    agent_name=sample["agent_name"],
                    include_nlp=False,
                    run_invariants=True,
                )
                latencies_ms.append(res["processing_ms"])

                if res["status"] == "SAFE":
                    safe_calls += 1
                else:
                    unsafe_calls += 1
                if res["action"] == "BLOCKED":
                    blocked_calls += 1
                if res["pii_count"] > 0:
                    pii_detected_calls += 1
                if not res["invariants_passed"]:
                    invariant_failures += 1

                sev_counts[res["max_severity"]] += 1
                for v in res["violations"]:
                    cat_counts[v["category"]] += 1

                if (idx + 1) % update_interval == 0 or (idx + 1) == count:
                    elapsed = max(1e-6, time.perf_counter() - t_start)
                    processed = idx + 1
                    with self._lock:
                        self._jobs[job_id].update(
                            {
                                "processed_calls": processed,
                                "percent": round(100.0 * processed / count, 1),
                                "safe_calls": safe_calls,
                                "unsafe_calls": unsafe_calls,
                                "blocked_calls": blocked_calls,
                                "pii_detected_calls": pii_detected_calls,
                                "invariant_failures": invariant_failures,
                                "duration_sec": round(elapsed, 3),
                                "throughput_cps": round(processed / elapsed, 1),
                                "category_counts": dict(cat_counts),
                                "severity_counts": dict(sev_counts),
                            }
                        )

            total_duration = max(1e-6, time.perf_counter() - t_start)
            latencies_ms.sort()
            n = len(latencies_ms)
            avg_ms = sum(latencies_ms) / max(1, n)
            p50 = latencies_ms[min(n - 1, int(0.50 * n))]
            p95 = latencies_ms[min(n - 1, int(0.95 * n))]
            p99 = latencies_ms[min(n - 1, int(0.99 * n))]

            final_metrics = {
                "status": "COMPLETED",
                "phase": "Completed",
                "processed_calls": count,
                "percent": 100.0,
                "safe_calls": safe_calls,
                "unsafe_calls": unsafe_calls,
                "blocked_calls": blocked_calls,
                "pii_detected_calls": pii_detected_calls,
                "invariant_failures": invariant_failures,
                "duration_sec": round(total_duration, 3),
                "throughput_cps": round(count / total_duration, 1),
                "avg_latency_ms": round(avg_ms, 4),
                "p50_latency_ms": round(p50, 4),
                "p95_latency_ms": round(p95, 4),
                "p99_latency_ms": round(p99, 4),
                "category_counts": dict(cat_counts),
                "severity_counts": dict(sev_counts),
            }

            with self._lock:
                self._jobs[job_id].update(final_metrics)

            with db_session(self.db_path) as conn:
                conn.execute(
                    """
                    INSERT INTO simulation_runs (
                        job_id, total_calls, processed_calls, safe_calls, unsafe_calls,
                        blocked_calls, pii_detected_calls, invariant_failures,
                        duration_sec, throughput_cps, avg_latency_ms,
                        p50_latency_ms, p95_latency_ms, p99_latency_ms,
                        category_counts_json, severity_counts_json, status, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'COMPLETED', ?)
                    """,
                    (
                        job_id,
                        count,
                        count,
                        safe_calls,
                        unsafe_calls,
                        blocked_calls,
                        pii_detected_calls,
                        invariant_failures,
                        final_metrics["duration_sec"],
                        final_metrics["throughput_cps"],
                        final_metrics["avg_latency_ms"],
                        final_metrics["p50_latency_ms"],
                        final_metrics["p95_latency_ms"],
                        final_metrics["p99_latency_ms"],
                        json.dumps(dict(cat_counts)),
                        json.dumps(dict(sev_counts)),
                        self._jobs[job_id]["created_at"],
                    ),
                )
        except Exception as exc:
            with self._lock:
                self._jobs[job_id]["status"] = "FAILED"
                self._jobs[job_id]["phase"] = f"Error: {exc}"
                self._jobs[job_id]["error"] = str(exc)
