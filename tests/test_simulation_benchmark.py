import time

from safevoice.benchmark import run_accuracy_benchmark
from safevoice.simulator import SimulationManager


def test_labeled_benchmark_accuracy(engine):
    report = run_accuracy_benchmark(engine, include_nlp=True)
    assert report["dataset_size"] == 40
    assert report["metrics"]["accuracy"] >= 95.0
    assert report["metrics"]["precision"] >= 95.0
    assert report["metrics"]["recall"] >= 95.0
    assert report["metrics"]["f1_score"] >= 95.0
    assert report["metrics"]["invariant_pass_rate"] == 100.0


def test_async_simulation_runner(engine, temp_db):
    mgr = SimulationManager(engine=engine, db_path=temp_db)
    job = mgr.start_simulation(total_calls=1500, unsafe_ratio=0.3, seed=7)
    job_id = job["job_id"]

    deadline = time.time() + 15.0
    final_job = job
    while time.time() < deadline:
        final_job = mgr.get_job(job_id)
        if final_job and final_job["status"] in {"COMPLETED", "FAILED"}:
            break
        time.sleep(0.1)

    assert final_job["status"] == "COMPLETED"
    assert final_job["processed_calls"] == 1500
    assert final_job["invariant_failures"] == 0
    assert final_job["throughput_cps"] > 100
    assert final_job["p50_latency_ms"] <= final_job["p95_latency_ms"] <= final_job["p99_latency_ms"]
