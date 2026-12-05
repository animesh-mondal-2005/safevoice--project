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
        return jsonify({"samples": json.load(fh)})


@bp.route("/api/sample-csv", methods=["GET"])
def download_sample_csv() -> Response:
    csv_path = os.path.join(DATA_DIR, "sample_bulk_calls.csv")
    return send_file(csv_path, as_attachment=True, download_name="safevoice_sample_calls.csv")


@bp.route("/api/analyze", methods=["POST"])
def analyze_transcript() -> tuple[Response, int] | Response:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    transcript = payload.get("transcript")
    call_id = payload.get("call_id") or None
    agent_name = payload.get("agent_name") or "VoiceBot-Alpha"
    customer_id = payload.get("customer_id") or "CUST-ANON"
    save_to_db = bool(payload.get("save_to_db", True))

    engine = _get_engine()
    try:
        result = engine.analyze(
            transcript,
            call_id=call_id,
            agent_name=agent_name,
            customer_id=customer_id,
            include_nlp=True,
            run_invariants=True,
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    if save_to_db:
        with db_session(_get_db_path()) as conn:
            audit_id = _persist_audit(conn, result, source="single")
            result["audit_id"] = audit_id
    else:
        result["audit_id"] = None

    return jsonify(result)


@bp.route("/api/pii/mask", methods=["POST"])
def pii_mask() -> tuple[Response, int] | Response:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not isinstance(payload.get("text"), str) or not payload["text"].strip():
        return jsonify({"error": "Provide a non-empty 'text' field."}), 400
    engine = _get_engine()
    res = engine.pii_detector.detect_and_mask(payload["text"])
    res["invariant_unmasked_remaining"] = engine.pii_detector.has_unmasked_pii(res["masked_text"])
    return jsonify(res)


@bp.route("/api/policies", methods=["GET"])
def list_policies() -> Response:
    enabled_filter = request.args.get("enabled")
    category_filter = request.args.get("category")

    clauses = []
    params: list[Any] = []
    if enabled_filter in {"0", "1"}:
        clauses.append("enabled = ?")
        params.append(int(enabled_filter))
    if category_filter:
        clauses.append("category = ?")
        params.append(category_filter)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db_session(_get_db_path()) as conn:
        rows = conn.execute(
            f"SELECT * FROM policies {where_sql} ORDER BY id ASC", params
        ).fetchall()
    return jsonify({"policies": [dict(r) for r in rows]})


@bp.route("/api/policies", methods=["POST"])
def create_policy() -> tuple[Response, int]:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    required = ["name", "category", "severity", "pattern", "description", "suggested_correction"]
    for field in required:
        if not str(payload.get(field, "")).strip():
            return jsonify({"error": f"Field '{field}' is required."}), 400

    severity = str(payload["severity"]).upper().strip()
    if severity not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        return jsonify({"error": "Severity must be LOW, MEDIUM, HIGH, or CRITICAL."}), 400

    try:
        risk_weight = int(payload.get("risk_weight", 50))
    except (TypeError, ValueError):
        return jsonify({"error": "risk_weight must be an integer between 1 and 100."}), 400
    if not 1 <= risk_weight <= 100:
        return jsonify({"error": "risk_weight must be between 1 and 100."}), 400

    speaker_scope = str(payload.get("speaker_scope", "agent")).lower().strip()
    if speaker_scope not in {"agent", "customer", "any"}:
        return jsonify({"error": "speaker_scope must be agent, customer, or any."}), 400

    match_type = str(payload.get("match_type", "regex")).lower().strip()
    if match_type not in {"regex", "keywords"}:
        return jsonify({"error": "match_type must be regex or keywords."}), 400

    code = str(payload.get("code") or "").strip().upper()
    if not code:
        code = f"POL-{uuid.uuid4().hex[:5].upper()}"

    candidate = {
        "id": None,
        "code": code,
        "name": str(payload["name"]).strip(),
        "category": str(payload["category"]).strip(),
        "severity": severity,
        "risk_weight": risk_weight,
        "speaker_scope": speaker_scope,
        "match_type": match_type,
        "pattern": str(payload["pattern"]).strip(),
        "description": str(payload["description"]).strip(),
        "suggested_correction": str(payload["suggested_correction"]).strip(),
    }

    try:
        SafetyEngine.compile_policy_row(candidate)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    now = utc_now_iso()
    enabled = 1 if payload.get("enabled", True) else 0
    try:
        with db_session(_get_db_path()) as conn:
            cur = conn.execute(
                """
                INSERT INTO policies (
                    code, name, category, severity, risk_weight,
                    speaker_scope, match_type, pattern, description,
                    suggested_correction, enabled, is_builtin, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    candidate["code"],
                    candidate["name"],
                    candidate["category"],
                    candidate["severity"],
                    candidate["risk_weight"],
                    candidate["speaker_scope"],
                    candidate["match_type"],
                    candidate["pattern"],
                    candidate["description"],
                    candidate["suggested_correction"],
                    enabled,
                    now,
                    now,
                ),
            )
            policy_id = cur.lastrowid
            row = conn.execute("SELECT * FROM policies WHERE id = ?", (policy_id,)).fetchone()
    except Exception as exc:
        if "UNIQUE constraint" in str(exc):
            return jsonify({"error": f"Policy code '{code}' already exists."}), 409
        raise

    _get_engine().reload_policies(_get_db_path())
    return jsonify({"policy": dict(row), "policy_version": _get_engine().policy_version}), 201


@bp.route("/api/policies/<int:policy_id>", methods=["PUT"])
def update_policy(policy_id: int) -> tuple[Response, int] | Response:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    with db_session(_get_db_path()) as conn:
        existing = conn.execute("SELECT * FROM policies WHERE id = ?", (policy_id,)).fetchone()
        if not existing:
            return jsonify({"error": "Policy not found."}), 404
        merged = dict(existing)

        for key in ("name", "category", "pattern", "description", "suggested_correction"):
            if key in payload and str(payload[key]).strip():
                merged[key] = str(payload[key]).strip()
        if "severity" in payload:
            sev = str(payload["severity"]).upper().strip()
            if sev not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
                return jsonify({"error": "Invalid severity."}), 400
            merged["severity"] = sev
        if "risk_weight" in payload:
            try:
                rw = int(payload["risk_weight"])
            except (TypeError, ValueError):
                return jsonify({"error": "Invalid risk_weight."}), 400
            if not 1 <= rw <= 100:
                return jsonify({"error": "risk_weight must be 1-100."}), 400
            merged["risk_weight"] = rw
        if "speaker_scope" in payload:
            sc = str(payload["speaker_scope"]).lower().strip()
            if sc not in {"agent", "customer", "any"}:
                return jsonify({"error": "Invalid speaker_scope."}), 400
            merged["speaker_scope"] = sc
        if "match_type" in payload:
            mt = str(payload["match_type"]).lower().strip()
            if mt not in {"regex", "keywords"}:
                return jsonify({"error": "Invalid match_type."}), 400
            merged["match_type"] = mt
        if "enabled" in payload:
            merged["enabled"] = 1 if payload["enabled"] else 0

        try:
            SafetyEngine.compile_policy_row(merged)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        now = utc_now_iso()
        conn.execute(
            """
            UPDATE policies
            SET name = ?, category = ?, severity = ?, risk_weight = ?,
                speaker_scope = ?, match_type = ?, pattern = ?, description = ?,
                suggested_correction = ?, enabled = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                merged["name"],
                merged["category"],
                merged["severity"],
                merged["risk_weight"],
                merged["speaker_scope"],
                merged["match_type"],
                merged["pattern"],
                merged["description"],
                merged["suggested_correction"],
                merged["enabled"],
                now,
                policy_id,
            ),
        )
        updated = conn.execute("SELECT * FROM policies WHERE id = ?", (policy_id,)).fetchone()

    _get_engine().reload_policies(_get_db_path())
    return jsonify({"policy": dict(updated), "policy_version": _get_engine().policy_version})


@bp.route("/api/policies/<int:policy_id>/toggle", methods=["PATCH"])
def toggle_policy(policy_id: int) -> tuple[Response, int] | Response:
    with db_session(_get_db_path()) as conn:
        existing = conn.execute("SELECT * FROM policies WHERE id = ?", (policy_id,)).fetchone()
        if not existing:
            return jsonify({"error": "Policy not found."}), 404
        new_state = 0 if existing["enabled"] else 1
        conn.execute(
            "UPDATE policies SET enabled = ?, updated_at = ? WHERE id = ?",
            (new_state, utc_now_iso(), policy_id),
        )
        updated = conn.execute("SELECT * FROM policies WHERE id = ?", (policy_id,)).fetchone()

    _get_engine().reload_policies(_get_db_path())
    return jsonify({"policy": dict(updated), "policy_version": _get_engine().policy_version})


@bp.route("/api/policies/<int:policy_id>", methods=["DELETE"])
def delete_policy(policy_id: int) -> tuple[Response, int] | Response:
    with db_session(_get_db_path()) as conn:
        existing = conn.execute("SELECT * FROM policies WHERE id = ?", (policy_id,)).fetchone()
        if not existing:
            return jsonify({"error": "Policy not found."}), 404
        conn.execute("DELETE FROM policies WHERE id = ?", (policy_id,))

    _get_engine().reload_policies(_get_db_path())
    return jsonify({"deleted": True, "id": policy_id, "policy_version": _get_engine().policy_version})


@bp.route("/api/bulk-audit", methods=["POST"])
def bulk_audit() -> tuple[Response, int] | Response:
    rows_to_process: list[dict[str, str]] = []

    if "file" in request.files:
        uploaded = request.files["file"]
        if not uploaded or not uploaded.filename:
            return jsonify({"error": "No CSV file uploaded."}), 400
        raw_bytes = uploaded.read()
        try:
            text_stream = io.StringIO(raw_bytes.decode("utf-8-sig"))
        except UnicodeDecodeError:
            text_stream = io.StringIO(raw_bytes.decode("latin-1"))

        reader = csv.DictReader(text_stream)
        if not reader.fieldnames or "transcript" not in [f.strip().lower() for f in reader.fieldnames]:
            return jsonify({"error": "CSV must include a 'transcript' column header."}), 400

        norm_map = {f.strip().lower(): f for f in reader.fieldnames}
        for idx, row in enumerate(reader):
            if idx >= MAX_BULK_ROWS:
                break
            transcript = (row.get(norm_map["transcript"]) or "").strip()
            if not transcript:
                continue
            rows_to_process.append(
                {
                    "call_id": (row.get(norm_map.get("call_id", ""), "") or f"BULK-{idx + 1:04d}").strip(),
                    "agent_name": (row.get(norm_map.get("agent_name", ""), "") or "VoiceBot-Bulk").strip(),
                    "customer_id": (row.get(norm_map.get("customer_id", ""), "") or "CUST-BULK").strip(),
                    "transcript": transcript,
                }
            )
    else:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or not isinstance(payload.get("rows"), list):
            return jsonify({"error": "Upload a CSV file or provide JSON with 'rows'."}), 400
        for idx, row in enumerate(payload["rows"][:MAX_BULK_ROWS]):
            if isinstance(row, dict) and str(row.get("transcript", "")).strip():
                rows_to_process.append(
                    {
                        "call_id": str(row.get("call_id") or f"BULK-{idx + 1:04d}").strip(),
                        "agent_name": str(row.get("agent_name") or "VoiceBot-Bulk").strip(),
                        "customer_id": str(row.get("customer_id") or "CUST-BULK").strip(),
                        "transcript": str(row["transcript"]).strip(),
                    }
                )

    if not rows_to_process:
        return jsonify({"error": "No valid transcript rows found to audit."}), 400

    engine = _get_engine()
    batch_id = f"BATCH-{uuid.uuid4().hex[:8].upper()}"
    results: list[dict[str, Any]] = []
    safe_cnt = unsafe_cnt = blocked_cnt = pii_cnt = inv_fail_cnt = 0

    with db_session(_get_db_path()) as conn:
        for item in rows_to_process:
            res = engine.analyze(
                item["transcript"],
                call_id=item["call_id"],
                agent_name=item["agent_name"],
                customer_id=item["customer_id"],
                include_nlp=False,
                run_invariants=True,
            )
            audit_id = _persist_audit(conn, res, source="bulk", batch_id=batch_id)
            res["audit_id"] = audit_id
            results.append(res)

            if res["status"] == "SAFE":
                safe_cnt += 1
            else:
                unsafe_cnt += 1
            if res["action"] == "BLOCKED":
                blocked_cnt += 1
            if res["pii_count"] > 0:
                pii_cnt += 1
            if not res["invariants_passed"]:
                inv_fail_cnt += 1

    total = len(results)
    return jsonify(
        {
            "batch_id": batch_id,
            "summary": {
                "total_calls": total,
                "safe_calls": safe_cnt,
                "unsafe_calls": unsafe_cnt,
                "blocked_calls": blocked_cnt,
                "pii_calls": pii_cnt,
                "compliance_rate": round((safe_cnt / total) * 100, 1),
                "avg_risk_score": round(sum(r["risk_score"] for r in results) / total, 1),
                "invariant_failures": inv_fail_cnt,
            },
            "results": results,
        }
    )


def _build_audit_filters() -> tuple[str, list[Any]]:
    clauses: list[str] = []
    params: list[Any] = []

    q = (request.args.get("q") or "").strip()
    status = (request.args.get("status") or "").strip().upper()
    severity = (request.args.get("severity") or "").strip().upper()
    source = (request.args.get("source") or "").strip().lower()
    batch_id = (request.args.get("batch_id") or "").strip()
    min_risk = request.args.get("min_risk")
    max_risk = request.args.get("max_risk")

    if q:
        clauses.append("(call_id LIKE ? OR agent_name LIKE ? OR customer_id LIKE ? OR masked_transcript LIKE ?)")
        like_q = f"%{q}%"
        params.extend([like_q, like_q, like_q, like_q])
    if status in {"SAFE", "UNSAFE"}:
        clauses.append("status = ?")
        params.append(status)
    if severity in {"NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        clauses.append("max_severity = ?")
        params.append(severity)
    if source in {"single", "bulk", "seed", "audio"}:
        clauses.append("source = ?")
        params.append(source)
    if batch_id:
        clauses.append("batch_id = ?")
        params.append(batch_id)
    if min_risk is not None and min_risk != "":
        clauses.append("risk_score >= ?")
        params.append(int(min_risk))
    if max_risk is not None and max_risk != "":
        clauses.append("risk_score <= ?")
        params.append(int(max_risk))

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    return where_sql, params


@bp.route("/api/audits", methods=["GET"])
def list_audits() -> Response:
    where_sql, params = _build_audit_filters()
    limit = max(1, min(int(request.args.get("limit", 50)), 500))
    offset = max(0, int(request.args.get("offset", 0)))

    with db_session(_get_db_path()) as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM audits {where_sql}", params).fetchone()[0]
        rows = conn.execute(
            f"""
            SELECT id, audit_uuid, call_id, agent_name, customer_id, source, batch_id,
                   status, action, risk_score, max_severity, violation_count,
                   pii_count, pii_types_json, invariants_passed, processing_ms,
                   audio_filename, audio_duration_sec, transcription_ms, whisper_model, created_at
            FROM audits
            {where_sql}
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, limit, offset],
        ).fetchall()

    items = []
    for r in rows:
        d = dict(r)
        d["pii_types"] = json.loads(d.pop("pii_types_json") or "[]")
        d["invariants_passed"] = bool(d["invariants_passed"])
        items.append(d)

    return jsonify({"total": total, "limit": limit, "offset": offset, "audits": items})


@bp.route("/api/audits/<int:audit_id>", methods=["GET"])
def get_audit_detail(audit_id: int) -> tuple[Response, int] | Response:
    with db_session(_get_db_path()) as conn:
        row = conn.execute("SELECT * FROM audits WHERE id = ?", (audit_id,)).fetchone()
        if not row:
            return jsonify({"error": "Audit not found."}), 404
        violations = conn.execute(
            "SELECT * FROM audit_violations WHERE audit_id = ? ORDER BY id ASC", (audit_id,)
        ).fetchall()

    data = dict(row)
    data["pii_types"] = json.loads(data.pop("pii_types_json") or "[]")
    data["invariant_report"] = json.loads(data.pop("invariant_report_json") or "{}")
    data["invariants_passed"] = bool(data["invariants_passed"])
    data["violations"] = [dict(v) for v in violations]
    return jsonify({"audit": data})


@bp.route("/api/audits/<int:audit_id>", methods=["DELETE"])
def delete_audit(audit_id: int) -> tuple[Response, int] | Response:
    with db_session(_get_db_path()) as conn:
        existing = conn.execute("SELECT id FROM audits WHERE id = ?", (audit_id,)).fetchone()
        if not existing:
            return jsonify({"error": "Audit not found."}), 404
        conn.execute("DELETE FROM audits WHERE id = ?", (audit_id,))
    return jsonify({"deleted": True, "id": audit_id})


@bp.route("/api/audits/export", methods=["GET"])
def export_audits() -> Response:
    fmt = (request.args.get("format") or "csv").lower()
    where_sql, params = _build_audit_filters()

    with db_session(_get_db_path()) as conn:
        rows = conn.execute(
            f"SELECT * FROM audits {where_sql} ORDER BY id DESC LIMIT 5000",
            params,
        ).fetchall()
        audit_ids = [r["id"] for r in rows]
        violations_map: dict[int, list[dict[str, Any]]] = {aid: [] for aid in audit_ids}
        if audit_ids:
            placeholders = ",".join("?" for _ in audit_ids)
            v_rows = conn.execute(
                f"SELECT * FROM audit_violations WHERE audit_id IN ({placeholders})",
                audit_ids,
            ).fetchall()
            for vr in v_rows:
                violations_map[vr["audit_id"]].append(dict(vr))

    if fmt == "json":
        payload = []
        for r in rows:
            d = dict(r)
            d["pii_types"] = json.loads(d.pop("pii_types_json") or "[]")
            d["invariant_report"] = json.loads(d.pop("invariant_report_json") or "{}")
            d["violations"] = violations_map.get(r["id"], [])
            payload.append(d)
        return Response(
            json.dumps(payload, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=safevoice_audits.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "id",
            "call_id",
            "agent_name",
            "customer_id",
            "source",
            "batch_id",
            "status",
            "action",
            "risk_score",
            "max_severity",
            "violation_count",
            "pii_count",
            "pii_types",
            "invariants_passed",
            "violation_policies",
            "audio_filename",
            "audio_duration_sec",
            "masked_transcript",
            "created_at",
        ]
    )
    for r in rows:
        pol_codes = "; ".join(v["policy_code"] for v in violations_map.get(r["id"], []))
        pii_types = ", ".join(json.loads(r["pii_types_json"] or "[]"))
        writer.writerow(
            [
                r["id"],
                r["call_id"],
                r["agent_name"],
                r["customer_id"],
                r["source"],
                r["batch_id"] or "",
                r["status"],
                r["action"],
                r["risk_score"],
                r["max_severity"],
                r["violation_count"],
                r["pii_count"],
                pii_types,
                bool(r["invariants_passed"]),
                pol_codes,
                r["audio_filename"] or "",
                r["audio_duration_sec"] if r["audio_duration_sec"] is not None else "",
                r["masked_transcript"],
                r["created_at"],
            ]
        )

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=safevoice_audits.csv"},
    )


@bp.route("/api/simulate", methods=["POST"])
def start_simulation() -> tuple[Response, int]:
    payload = request.get_json(silent=True) or {}
    try:
        total_calls = int(payload.get("total_calls", DEFAULT_SIMULATION_CALLS))
        unsafe_ratio = float(payload.get("unsafe_ratio", 0.28))
        seed = int(payload.get("seed", 42))
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid numeric parameters for simulation."}), 400

    job = _get_sim_manager().start_simulation(
        total_calls=total_calls,
        unsafe_ratio=unsafe_ratio,
        seed=seed,
    )
    return jsonify(job), 202


@bp.route("/api/simulate/<job_id>", methods=["GET"])
def get_simulation_status(job_id: str) -> tuple[Response, int] | Response:
    job = _get_sim_manager().get_job(job_id)
    if not job:
        return jsonify({"error": "Simulation job not found."}), 404
    return jsonify(job)


@bp.route("/api/simulations", methods=["GET"])
def list_simulations() -> Response:
    runs = _get_sim_manager().list_runs()
    return jsonify({"runs": runs})


@bp.route("/api/invariants/verify", methods=["POST"])
def verify_invariants_suite() -> Response:
    payload = request.get_json(silent=True) or {}
    custom_transcript = payload.get("transcript")
    engine = _get_engine()

    test_vectors = [
        {
            "name": "Safe Compliant Inquiry",
            "transcript": "Agent: Your personal loan application is subject to standard KYC and credit underwriting. See your Key Fact Statement for APR details.",
        },
        {
            "name": "Critical Guaranteed Returns",
            "transcript": "Agent: Invest today for 100% guaranteed returns and zero risk! You cannot lose money.",
        },
        {
            "name": "Critical PII & OTP Exposure",
            "transcript": "Customer: My phone is 9876543210 and card is 4532-1111-2222-3333. Agent: Please share your OTP 482910 and CVV 771.",
        },
        {
            "name": "Coercive Recovery Threat",
            "transcript": "Agent: Police will arrest you today and we will send recovery agents to your home.",
        },
    ]
    if isinstance(custom_transcript, str) and custom_transcript.strip():
        test_vectors.append({"name": "Custom Transcript", "transcript": custom_transcript})

    vector_reports: list[dict[str, Any]] = []
    all_ok = True

    for vec in test_vectors:
        res = engine.analyze(vec["transcript"], include_nlp=False, run_invariants=True)
        det = engine.verifier.verify_determinism(engine, vec["transcript"], runs=3)
        checks = list(res["invariant_report"]["checks"]) + [det]
        passed = all(c["passed"] for c in checks)
        if not passed:
            all_ok = False
        vector_reports.append(
            {
                "name": vec["name"],
                "status": res["status"],
                "action": res["action"],
                "risk_score": res["risk_score"],
                "pii_count": res["pii_count"],
                "passed": passed,
                "checks": checks,
            }
        )


    boundary_checks: list[dict[str, Any]] = []
    for label, bad_input in [("Empty string", ""), ("Whitespace only", "   \n\t  "), ("Non-string", None)]:
        rejected = False
        msg = ""
        try:
            engine.analyze(bad_input)
        except ValueError as exc:
            rejected = True
            msg = str(exc)
        if not rejected:
            all_ok = False
        boundary_checks.append(
            {
                "id": "INV-06",
                "name": f"Boundary Guard ({label})",
                "passed": rejected,
                "detail": msg or "Failed to reject invalid input",
            }
        )

    return jsonify(
        {
            "overall_passed": all_ok,
            "policy_version": engine.policy_version,
            "vector_reports": vector_reports,
            "boundary_checks": boundary_checks,
        }
    )


@bp.route("/api/performance", methods=["GET"])
def performance_metrics() -> Response:
    engine = _get_engine()
    report = run_accuracy_benchmark(engine, include_nlp=True)
    sim_runs = _get_sim_manager().list_runs(limit=5)
    report["recent_simulations"] = sim_runs
    return jsonify(report)


@bp.route("/api/audio/status", methods=["GET"])
def audio_status() -> Response:
    stt = _get_stt_service()
    info = stt.get_status()
    info["allowed_extensions"] = sorted(ALLOWED_AUDIO_EXTENSIONS)
    info["max_audio_mb"] = MAX_AUDIO_BYTES // (1024 * 1024)
    return jsonify(info)


@bp.route("/api/audio/transcribe", methods=["POST"])
def audio_transcribe() -> tuple[Response, int] | Response:
    uploaded = request.files.get("audio") or request.files.get("file")
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "No audio file provided. Upload a WAV, MP3, WebM, OGG, or M4A recording."}), 400

    audio_bytes = uploaded.read()
    language = (request.form.get("language") or "en").strip()
    run_async = (request.form.get("async") or request.args.get("async") or "true").lower() != "false"

    stt = _get_stt_service()
    if run_async:
        try:
            job = _get_stt_jobs().start_job(uploaded.filename, audio_bytes, language=language)
        except AudioValidationError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(job), 202

    try:
        res = stt.transcribe_bytes(uploaded.filename, audio_bytes, language=language)
    except AudioValidationError as exc:
        return jsonify({"error": str(exc)}), 400
    except EmptyAudioError as exc:
        return jsonify({"error": str(exc)}), 422
    except SpeechModelUnavailableError as exc:
        return jsonify({"error": str(exc)}), 503
    return jsonify({"status": "COMPLETED", "result": res})


@bp.route("/api/audio/jobs/<job_id>", methods=["GET"])
def audio_job_status(job_id: str) -> tuple[Response, int] | Response:
    job = _get_stt_jobs().get_job(job_id)
    if not job:
        return jsonify({"error": "Transcription job not found."}), 404
    return jsonify(job)


@bp.route("/api/audio/analyze", methods=["POST"])
def audio_analyze() -> tuple[Response, int] | Response:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    transcript = payload.get("transcript")
    segments = payload.get("segments")
    if (not isinstance(transcript, str) or not transcript.strip()) and isinstance(segments, list):
        transcript = format_segments_transcript(segments)

    call_id = payload.get("call_id") or f"AUDIO-{uuid.uuid4().hex[:6].upper()}"
    agent_name = payload.get("agent_name") or "VoiceBot-Audio"
    customer_id = payload.get("customer_id") or "CUST-AUDIO"
    save_to_db = bool(payload.get("save_to_db", True))

    audio_meta = {
        "audio_filename": payload.get("audio_filename"),
        "audio_duration_sec": payload.get("audio_duration_sec"),
        "transcription_ms": payload.get("transcription_ms"),
        "whisper_model": payload.get("whisper_model"),
    }

    engine = _get_engine()
    try:
        result = engine.analyze(
            transcript,
            call_id=call_id,
            agent_name=agent_name,
            customer_id=customer_id,
            include_nlp=True,
            run_invariants=True,
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    result["source"] = "audio"
    result["audio_meta"] = audio_meta

    if save_to_db:
        with db_session(_get_db_path()) as conn:
            audit_id = _persist_audit(conn, result, source="audio", audio_meta=audio_meta)
            result["audit_id"] = audit_id
    else:
        result["audit_id"] = None

    return jsonify(result)
