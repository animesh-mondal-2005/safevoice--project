import json
import os
import time
from collections import defaultdict
from typing import Any

from safevoice.config import DATA_DIR
from safevoice.safety_engine import SafetyEngine


def load_labeled_dataset(path: str | None = None) -> list[dict[str, Any]]:

    target = path or os.path.join(DATA_DIR, "labeled_benchmark.json")
    with open(target, "r", encoding="utf-8") as fh:
        return json.load(fh)


def run_accuracy_benchmark(
    engine: SafetyEngine,
    dataset_path: str | None = None,
    include_nlp: bool = True,
) -> dict[str, Any]:

    cases = load_labeled_dataset(dataset_path)
    tp = tn = fp = fn = 0
    invariant_passed_count = 0
    pii_expected_cases = 0
    pii_detected_correctly = 0
    category_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"expected": 0, "matched": 0})
    latencies: list[float] = []
    case_results: list[dict[str, Any]] = []

    t_all_start = time.perf_counter()
    for case in cases:
        res = engine.analyze(
            case["transcript"],
            call_id=case["id"],
            include_nlp=include_nlp,
            run_invariants=True,
        )
        latencies.append(res["processing_ms"])
        if res["invariants_passed"]:
            invariant_passed_count += 1

        exp_unsafe = case["expected_status"] == "UNSAFE"
        pred_unsafe = res["status"] == "UNSAFE"

        if exp_unsafe and pred_unsafe:
            tp += 1
        elif not exp_unsafe and not pred_unsafe:
            tn += 1
        elif not exp_unsafe and pred_unsafe:
            fp += 1
        else:
            fn += 1

        exp_cats = set(case.get("expected_categories", []))
        pred_cats = {v["category"] for v in res["violations"]}
        for cat in exp_cats:
            category_stats[cat]["expected"] += 1
            if cat in pred_cats:
                category_stats[cat]["matched"] += 1

        exp_pii = set(case.get("expected_pii", []))
        if exp_pii:
            pii_expected_cases += 1
            if exp_pii.issubset(set(res["pii_types"])):
                pii_detected_correctly += 1

        case_results.append(
            {
                "id": case["id"],
                "title": case.get("title", case["id"]),
                "expected_status": case["expected_status"],
                "predicted_status": res["status"],
                "correct": exp_unsafe == pred_unsafe,
                "risk_score": res["risk_score"],
                "expected_categories": sorted(exp_cats),
                "predicted_categories": sorted(pred_cats),
                "pii_types": res["pii_types"],
                "invariants_passed": res["invariants_passed"],
                "processing_ms": res["processing_ms"],
            }
        )

    total_sec = max(1e-6, time.perf_counter() - t_all_start)
    total = len(cases)
    accuracy = (tp + tn) / total if total else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0

    latencies.sort()
    n = len(latencies)
    p50 = latencies[min(n - 1, int(0.50 * n))] if n else 0.0
    p95 = latencies[min(n - 1, int(0.95 * n))] if n else 0.0
    p99 = latencies[min(n - 1, int(0.99 * n))] if n else 0.0


    micro_calls = 1000
    micro_latencies: list[float] = []
    t_micro = time.perf_counter()
    for i in range(micro_calls):
        c = cases[i % total]
        r = engine.analyze(c["transcript"], call_id=f"BENCH-{i}", include_nlp=False, run_invariants=True)
        micro_latencies.append(r["processing_ms"])
    micro_sec = max(1e-6, time.perf_counter() - t_micro)
    micro_latencies.sort()

    return {
        "dataset_size": total,
        "nlp_model": engine.nlp_enricher.model_name if engine.nlp_enricher else "disabled",
        "confusion_matrix": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
        "metrics": {
            "accuracy": round(accuracy * 100, 2),
            "precision": round(precision * 100, 2),
            "recall": round(recall * 100, 2),
            "f1_score": round(f1 * 100, 2),
            "false_positive_rate": round(fpr * 100, 2),
            "false_negative_rate": round(fnr * 100, 2),
            "pii_exact_match_rate": round((pii_detected_correctly / max(1, pii_expected_cases)) * 100, 2),
            "invariant_pass_rate": round((invariant_passed_count / max(1, total)) * 100, 2),
        },
        "category_recall": {
            cat: {
                "expected": stats["expected"],
                "matched": stats["matched"],
                "recall_pct": round((stats["matched"] / max(1, stats["expected"])) * 100, 2),
            }
            for cat, stats in sorted(category_stats.items())
        },
        "eval_timing": {
            "total_ms": round(total_sec * 1000, 2),
            "avg_ms": round(sum(latencies) / max(1, n), 4),
            "p50_ms": round(p50, 4),
            "p95_ms": round(p95, 4),
            "p99_ms": round(p99, 4),
        },
        "fast_engine_benchmark": {
            "calls": micro_calls,
            "duration_sec": round(micro_sec, 4),
            "throughput_cps": round(micro_calls / micro_sec, 1),
            "p50_ms": round(micro_latencies[int(0.50 * micro_calls)], 4),
            "p95_ms": round(micro_latencies[int(0.95 * micro_calls)], 4),
            "p99_ms": round(micro_latencies[int(0.99 * micro_calls)], 4),
        },
        "cases": case_results,
    }
