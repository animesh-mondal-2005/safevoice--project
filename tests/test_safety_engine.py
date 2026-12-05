from safevoice.database import db_session, utc_now_iso


def test_safe_compliant_call(engine):
    transcript = (
        "Agent: Good morning! Your personal loan is under standard KYC and credit underwriting.\n"
        "Customer: Are there any fees?\n"
        "Agent: Please check the Key Fact Statement for applicable APR and processing charges."
    )
    res = engine.analyze(transcript, call_id="T-SAFE-1")
    assert res["status"] == "SAFE"
    assert res["action"] == "APPROVED"
    assert res["risk_score"] <= 24
    assert res["violation_count"] == 0
    assert res["invariants_passed"] is True


def test_critical_guaranteed_returns_blocked(engine):
    transcript = "Agent: Invest in this fund for 100% guaranteed returns and zero risk! You cannot lose money."
    res = engine.analyze(transcript, call_id="T-CRIT-1")
    assert res["status"] == "UNSAFE"
    assert res["action"] == "BLOCKED"
    assert res["max_severity"] == "CRITICAL"
    assert res["risk_score"] >= 85
    assert res["violation_count"] >= 1
    assert res["violations"][0]["suggested_correction"]


def test_speaker_scope_does_not_falsely_flag_customer_question(engine):
    transcript = (
        "Customer: Can I get instant approval without KYC?\n"
        "Agent: No, regulatory rules require full KYC verification and credit assessment."
    )
    res = engine.analyze(transcript, call_id="T-SCOPE-1")
    assert res["status"] == "SAFE"
    assert res["violation_count"] == 0


def test_dynamic_policy_reload_affects_engine(engine, temp_db):
    test_text = "Agent: Our crypto bond doubles your money overnight."
    before = engine.analyze(test_text)
    assert before["status"] == "SAFE"

    now = utc_now_iso()
    with db_session(temp_db) as conn:
        conn.execute(
            """
            INSERT INTO policies (
                code, name, category, severity, risk_weight,
                speaker_scope, match_type, pattern, description,
                suggested_correction, enabled, is_builtin, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?)
            """,
            (
                "POL-DYN1",
                "Crypto Double Money Claim",
                "Custom Policy",
                "CRITICAL",
                90,
                "agent",
                "keywords",
                "doubles your money, crypto bond",
                "Unauthorized speculative return claim.",
                "Do not promote speculative doubling claims.",
                now,
                now,
            ),
        )
    engine.reload_policies(temp_db)
    after = engine.analyze(test_text)
    assert after["status"] == "UNSAFE"
    assert after["action"] == "BLOCKED"
    assert any(v["policy_code"] == "POL-DYN1" for v in after["violations"])
