import csv
import io
import json
import os
import re
import uuid
from typing import Any

from flask import Blueprint, Response, current_app, jsonify, render_template, request, send_file

from safevoice.benchmark import run_accuracy_benchmark
from safevoice.config import ALLOWED_AUDIO_EXTENSIONS, DATA_DIR, DEFAULT_SIMULATION_CALLS, MAX_AUDIO_BYTES, MAX_BULK_ROWS
from safevoice.database import db_session, utc_now_iso
from safevoice.safety_engine import SafetyEngine
from safevoice.speech_to_text import (
    AudioValidationError,
    EmptyAudioError,
    SpeechModelUnavailableError,
    format_segments_transcript,
)

bp = Blueprint("safevoice", __name__)


def _get_engine() -> SafetyEngine:
    return current_app.config["SAFETY_ENGINE"]


def _get_sim_manager():
    return current_app.config["SIM_MANAGER"]


def _get_stt_service():
    return current_app.config["STT_SERVICE"]


def _get_stt_jobs():
    return current_app.config["STT_JOBS"]


def _get_db_path() -> str | None:
    return current_app.config.get("DB_PATH")


def _persist_audit(
    conn: Any,
    result: dict[str, Any],
    source: str = "single",
    batch_id: str | None = None,
    audio_meta: dict[str, Any] | None = None,
) -> int:

    now = utc_now_iso()
    ameta = audio_meta or {}
    cur = conn.execute(
        """
        INSERT INTO audits (
            audit_uuid, call_id, agent_name, customer_id, source, batch_id,
            masked_transcript, status, action, risk_score, max_severity,
            violation_count, pii_count, pii_types_json, invariants_passed,
            invariant_report_json, processing_ms, audio_filename,
            audio_duration_sec, transcription_ms, whisper_model, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            result["audit_uuid"],
            result["call_id"],
            result["agent_name"],
            result["customer_id"],
            source,
            batch_id,
            result["masked_transcript"],
            result["status"],
            result["action"],
            result["risk_score"],
            result["max_severity"],
            result["violation_count"],
            result["pii_count"],
            json.dumps(result["pii_types"]),
            1 if result["invariants_passed"] else 0,
            json.dumps(result["invariant_report"]),
            result["processing_ms"],
            ameta.get("audio_filename"),
            ameta.get("audio_duration_sec"),
            ameta.get("transcription_ms"),
            ameta.get("whisper_model"),
            now,
        ),
    )
    audit_id = int(cur.lastrowid)
    for v in result["violations"]:
        conn.execute(
            """
            INSERT INTO audit_violations (
                audit_id, policy_id, policy_code, policy_name, category,
                severity, risk_contribution, speaker, turn_index,
                offending_text, explanation, suggested_correction
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                audit_id,
                v["policy_id"],
                v["policy_code"],
                v["policy_name"],
                v["category"],
                v["severity"],
                v["risk_contribution"],
                v["speaker"],
                v["turn_index"],
                v["offending_text"],
                v["explanation"],
                v["suggested_correction"],
            ),
        )
    return audit_id


@bp.route("/")
@bp.route("/privacy")
@bp.route("/terms")
@bp.route("/security")
def index() -> str:
    return render_template("index.html")


@bp.route("/robots.txt", methods=["GET"])
def robots_txt() -> Response:
    content = (
        "User-agent: *\n"
        "Allow: /\n"
        "Allow: /privacy\n"
        "Allow: /terms\n"
        "Allow: /security\n"
        "Disallow: /api/\n"
        f"Sitemap: {request.url_root.rstrip('/')}/sitemap.xml\n"
    )
    return Response(content, mimetype="text/plain")


@bp.route("/sitemap.xml", methods=["GET"])
def sitemap_xml() -> Response:
    base = request.url_root.rstrip("/")
    urls = ["", "/privacy", "/terms", "/security"]
    items = "\n".join(
        f"  <url><loc>{base}{u or '/'}</loc><changefreq>weekly</changefreq></url>"
        for u in urls
    )
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"{items}\n"
        "</urlset>\n"
    )
    return Response(xml, mimetype="application/xml")


@bp.route("/api/health", methods=["GET"])
def health() -> Response:
    engine = _get_engine()
    with db_session(_get_db_path()) as conn:
        audit_count = conn.execute("SELECT COUNT(*) FROM audits").fetchone()[0]
        policy_count = conn.execute("SELECT COUNT(*) FROM policies WHERE enabled = 1").fetchone()[0]
    return jsonify(
        {
            "status": "ok",
            "service": "SafeVoice AI",
            "policy_version": engine.policy_version,
            "active_policies": policy_count,
            "total_audits": audit_count,
            "nlp_model": engine.nlp_enricher.model_name if engine.nlp_enricher else "disabled",
            "speech_to_text": _get_stt_service().get_status(),
        }
    )


@bp.route("/api/dashboard", methods=["GET"])
def dashboard() -> Response:
    with db_session(_get_db_path()) as conn:
        agg = conn.execute(
            """
            SELECT
                COUNT(*) AS total_calls,
                SUM(CASE WHEN status = 'SAFE' THEN 1 ELSE 0 END) AS safe_calls,
                SUM(CASE WHEN status = 'UNSAFE' THEN 1 ELSE 0 END) AS unsafe_calls,
                SUM(CASE WHEN action = 'BLOCKED' THEN 1 ELSE 0 END) AS blocked_calls,
                SUM(CASE WHEN action = 'FLAGGED' THEN 1 ELSE 0 END) AS flagged_calls,
                COALESCE(ROUND(AVG(risk_score), 1), 0) AS avg_risk_score,
                COALESCE(SUM(violation_count), 0) AS total_violations,
                COALESCE(SUM(pii_count), 0) AS total_pii_masked,
                SUM(CASE WHEN invariants_passed = 1 THEN 1 ELSE 0 END) AS invariants_ok
            FROM audits
            """
        ).fetchone()

        total_calls = agg["total_calls"] or 0
        safe_calls = agg["safe_calls"] or 0
        unsafe_calls = agg["unsafe_calls"] or 0
        invariants_ok = agg["invariants_ok"] or 0
        compliance_rate = round((safe_calls / total_calls) * 100, 1) if total_calls else 100.0
        invariant_rate = round((invariants_ok / total_calls) * 100, 1) if total_calls else 100.0

        active_policies = conn.execute(
            "SELECT COUNT(*) FROM policies WHERE enabled = 1"
        ).fetchone()[0]
        total_policies = conn.execute("SELECT COUNT(*) FROM policies").fetchone()[0]

        sev_rows = conn.execute(
            "SELECT max_severity, COUNT(*) AS cnt FROM audits GROUP BY max_severity"
        ).fetchall()
        severity_dist = {"NONE": 0, "LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        for r in sev_rows:
            severity_dist[r["max_severity"]] = r["cnt"]

        hist_row = conn.execute(
            """
            SELECT
                SUM(CASE WHEN risk_score BETWEEN 0 AND 24 THEN 1 ELSE 0 END) AS b0,
                SUM(CASE WHEN risk_score BETWEEN 25 AND 39 THEN 1 ELSE 0 END) AS b1,
                SUM(CASE WHEN risk_score BETWEEN 40 AND 64 THEN 1 ELSE 0 END) AS b2,
                SUM(CASE WHEN risk_score BETWEEN 65 AND 84 THEN 1 ELSE 0 END) AS b3,
                SUM(CASE WHEN risk_score BETWEEN 85 AND 100 THEN 1 ELSE 0 END) AS b4
            FROM audits
            """
        ).fetchone()
        risk_histogram = [
            {"label": "0-24 (Safe)", "count": hist_row["b0"] or 0},
            {"label": "25-39 (Low)", "count": hist_row["b1"] or 0},
            {"label": "40-64 (Med)", "count": hist_row["b2"] or 0},
            {"label": "65-84 (High)", "count": hist_row["b3"] or 0},
            {"label": "85-100 (Crit)", "count": hist_row["b4"] or 0},
        ]

        cat_rows = conn.execute(
            """
            SELECT category, COUNT(*) AS cnt
            FROM audit_violations
            GROUP BY category
            ORDER BY cnt DESC
            """
        ).fetchall()
        violations_by_category = [{"category": r["category"], "count": r["cnt"]} for r in cat_rows]

        top_pol_rows = conn.execute(
            """
            SELECT policy_code, policy_name, severity, COUNT(*) AS cnt
            FROM audit_violations
            GROUP BY policy_code, policy_name, severity
            ORDER BY cnt DESC
            LIMIT 6
            """
        ).fetchall()
        top_policies = [dict(r) for r in top_pol_rows]

        recent_rows = conn.execute(
            """
            SELECT id, call_id, agent_name, source, status, action, risk_score,
                   max_severity, violation_count, pii_count, invariants_passed, created_at
            FROM audits
            ORDER BY id DESC
            LIMIT 12
            """
        ).fetchall()
        recent_audits = [dict(r) for r in recent_rows]

        trend_rows = conn.execute(
            """
            SELECT id, call_id, risk_score, status, created_at
            FROM audits
            ORDER BY id DESC
            LIMIT 20
            """
        ).fetchall()
        trend_series = [dict(r) for r in reversed(trend_rows)]

        latest_sim_row = conn.execute(
            "SELECT * FROM simulation_runs ORDER BY id DESC LIMIT 1"
        ).fetchone()
        latest_simulation = dict(latest_sim_row) if latest_sim_row else None

    return jsonify(
        {
            "kpis": {
                "total_calls": total_calls,
                "safe_calls": safe_calls,
                "unsafe_calls": unsafe_calls,
                "blocked_calls": agg["blocked_calls"] or 0,
                "flagged_calls": agg["flagged_calls"] or 0,
                "compliance_rate": compliance_rate,
                "avg_risk_score": agg["avg_risk_score"],
                "total_violations": agg["total_violations"],
                "total_pii_masked": agg["total_pii_masked"],
                "invariant_pass_rate": invariant_rate,
                "active_policies": active_policies,
                "total_policies": total_policies,
            },
            "severity_distribution": severity_dist,
            "risk_histogram": risk_histogram,
            "violations_by_category": violations_by_category,
            "top_policies": top_policies,
            "recent_audits": recent_audits,
            "trend_series": trend_series,
            "latest_simulation": latest_simulation,
        }
    )


@bp.route("/api/samples", methods=["GET"])
def get_samples() -> Response:
    sample_path = os.path.join(DATA_DIR, "sample_transcripts.json")
    with open(sample_path, "r", encoding="utf-8") as fh:
