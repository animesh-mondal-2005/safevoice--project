import argparse
import csv
import os
import subprocess
import sys
import time

from safevoice.benchmark import run_accuracy_benchmark
from safevoice.config import DATA_DIR, DEFAULT_DB_PATH
from safevoice.database import init_db
from safevoice.safety_engine import SafetyEngine
from safevoice.speech_to_text import SpeechToTextService


def main() -> int:
    parser = argparse.ArgumentParser(description="SafeVoice AI One-Command End-to-End Evaluation")
    parser.add_argument("--serve", action="store_true", help="Start the Flask/Waitress web server after evaluation.")
    args = parser.parse_args()

    t_total = time.perf_counter()
    print("=" * 72)
    print("SafeVoice AI — End-to-End Evaluation Routine (with faster-whisper STT)")
    print("=" * 72)


    init_db(DEFAULT_DB_PATH, seed=True)
    engine = SafetyEngine(db_path=DEFAULT_DB_PATH, enable_nlp=True)
    print(f"[1/4] Engine Ready | Policy Version: v{engine.policy_version} | Active Policies: {len(engine.active_policies)}")
    print(f"      NLP Enricher: {engine.nlp_enricher.model_name if engine.nlp_enricher else 'disabled'}")


    wav_path = os.path.join(DATA_DIR, "sample_violation_call.wav")
    stt = SpeechToTextService()
    with open(wav_path, "rb") as fh:
        wav_bytes = fh.read()
    stt_res = stt.transcribe_bytes("sample_violation_call.wav", wav_bytes, language="en")
    audio_audit = engine.analyze(
        stt_res["transcript"],
        call_id="E2E-AUDIO-01",
        agent_name="VoiceBot-Audio",
        include_nlp=True,
        run_invariants=True,
    )
    print(
        f"[2/4] Whisper STT ({stt_res['model_name']}) | Audio: {stt_res['duration_sec']}s | "
        f"STT Time: {stt_res['transcription_ms']} ms | Segments: {len(stt_res['segments'])}"
    )
    print(
        f"      Audio Audit Verdict: {audio_audit['status']} ({audio_audit['action']}) | "
        f"Risk: {audio_audit['risk_score']}/100 | PII: {audio_audit['pii_types']} | "
        f"Invariants Passed: {audio_audit['invariants_passed']}"
    )
    assert audio_audit["status"] == "UNSAFE" and audio_audit["action"] == "BLOCKED"
    assert audio_audit["invariants_passed"] is True


    csv_path = os.path.join(DATA_DIR, "sample_bulk_calls.csv")
    bulk_results = []
    with open(csv_path, "r", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            res = engine.analyze(
                row["transcript"],
                call_id=row["call_id"],
                agent_name=row["agent_name"],
                customer_id=row["customer_id"],
                include_nlp=False,
                run_invariants=True,
            )
            bulk_results.append(res)
    safe_cnt = sum(1 for r in bulk_results if r["status"] == "SAFE")
    unsafe_cnt = len(bulk_results) - safe_cnt
    inv_ok = all(r["invariants_passed"] for r in bulk_results)
    print(
        f"[3/4] CSV Bulk Audit ({len(bulk_results)} calls) | Safe: {safe_cnt} | Unsafe: {unsafe_cnt} | "
        f"Invariants All Passed: {inv_ok}"
    )
    assert inv_ok


    bm = run_accuracy_benchmark(engine, include_nlp=True)
    m = bm["metrics"]
    fb = bm["fast_engine_benchmark"]
    print(
        f"[4/4] Labeled Benchmark ({bm['dataset_size']} calls) | Accuracy: {m['accuracy']}% | "
        f"Precision: {m['precision']}% | Recall: {m['recall']}% | F1: {m['f1_score']}% | "
        f"Invariant Pass Rate: {m['invariant_pass_rate']}%"
    )
    print(
        f"      Fast-Path (1,000 calls): {fb['throughput_cps']} calls/sec | "
        f"P50: {fb['p50_ms']} ms | P95: {fb['p95_ms']} ms | P99: {fb['p99_ms']} ms"
    )
    assert m["invariant_pass_rate"] == 100.0

    elapsed = round(time.perf_counter() - t_total, 2)
    print("=" * 72)
    print(f"ALL END-TO-END CHECKS PASSED IN {elapsed}s")
    print("=" * 72)

    if args.serve:
        print("Starting SafeVoice AI web server on http://127.0.0.1:5000 ...")
        return subprocess.call([sys.executable, "app.py"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
