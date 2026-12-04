import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Iterator

from safevoice.config import DEFAULT_DB_PATH


def utc_now_iso() -> str:

    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_connection(db_path: str | None = None) -> sqlite3.Connection:

    path = db_path or os.environ.get("SAFEVOICE_DB_PATH", DEFAULT_DB_PATH)
    conn = sqlite3.connect(path, check_same_thread=False, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


@contextmanager
def db_session(db_path: str | None = None) -> Iterator[sqlite3.Connection]:

    conn = get_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS policies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    risk_weight INTEGER NOT NULL CHECK(risk_weight BETWEEN 1 AND 100),
    speaker_scope TEXT NOT NULL DEFAULT 'agent' CHECK(speaker_scope IN ('agent', 'customer', 'any')),
    match_type TEXT NOT NULL DEFAULT 'regex' CHECK(match_type IN ('regex', 'keywords')),
    pattern TEXT NOT NULL,
    description TEXT NOT NULL,
    suggested_correction TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    is_builtin INTEGER NOT NULL DEFAULT 0 CHECK(is_builtin IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_uuid TEXT UNIQUE NOT NULL,
    call_id TEXT NOT NULL,
    agent_name TEXT NOT NULL DEFAULT 'VoiceBot-Alpha',
    customer_id TEXT NOT NULL DEFAULT 'CUST-ANON',
    source TEXT NOT NULL DEFAULT 'single',
    batch_id TEXT,
    masked_transcript TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('SAFE', 'UNSAFE')),
    action TEXT NOT NULL CHECK(action IN ('APPROVED', 'FLAGGED', 'BLOCKED')),
    risk_score INTEGER NOT NULL CHECK(risk_score BETWEEN 0 AND 100),
    max_severity TEXT NOT NULL,
    violation_count INTEGER NOT NULL DEFAULT 0,
    pii_count INTEGER NOT NULL DEFAULT 0,
    pii_types_json TEXT NOT NULL DEFAULT '[]',
    invariants_passed INTEGER NOT NULL DEFAULT 1,
    invariant_report_json TEXT NOT NULL DEFAULT '{}',
    processing_ms REAL NOT NULL DEFAULT 0.0,
    audio_filename TEXT,
    audio_duration_sec REAL,
    transcription_ms REAL,
    whisper_model TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_violations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id INTEGER NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
    policy_id INTEGER REFERENCES policies(id) ON DELETE SET NULL,
    policy_code TEXT NOT NULL,
    policy_name TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    risk_contribution INTEGER NOT NULL,
    speaker TEXT NOT NULL,
    turn_index INTEGER NOT NULL DEFAULT 0,
    offending_text TEXT NOT NULL,
    explanation TEXT NOT NULL,
    suggested_correction TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS simulation_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT UNIQUE NOT NULL,
    total_calls INTEGER NOT NULL,
    processed_calls INTEGER NOT NULL,
    safe_calls INTEGER NOT NULL,
    unsafe_calls INTEGER NOT NULL,
    blocked_calls INTEGER NOT NULL,
    pii_detected_calls INTEGER NOT NULL,
    invariant_failures INTEGER NOT NULL DEFAULT 0,
    duration_sec REAL NOT NULL,
    throughput_cps REAL NOT NULL,
    avg_latency_ms REAL NOT NULL,
    p50_latency_ms REAL NOT NULL,
    p95_latency_ms REAL NOT NULL,
