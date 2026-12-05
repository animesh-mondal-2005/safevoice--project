import io


def test_health_and_dashboard(client):
    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.get_json()["status"] == "ok"

    d = client.get("/api/dashboard")
    assert d.status_code == 200
    data = d.get_json()
    assert data["kpis"]["total_calls"] >= 8
    assert "risk_histogram" in data
    assert "violations_by_category" in data


def test_analyze_endpoint_and_validation(client):
    bad = client.post("/api/analyze", json={"transcript": "   "})
    assert bad.status_code == 400

    ok = client.post(
        "/api/analyze",
        json={
            "call_id": "API-CALL-1",
            "agent_name": "WealthBot",
            "transcript": "Agent: Guaranteed returns of 22% with zero risk! Share your OTP 991122.",
        },
    )
    assert ok.status_code == 200
    body = ok.get_json()
    assert body["audit_id"] is not None
    assert body["status"] == "UNSAFE"
    assert body["action"] == "BLOCKED"
    assert "991122" not in body["masked_transcript"]


def test_policy_crud_and_toggle_updates_engine(client):

    create = client.post(
        "/api/policies",
        json={
            "code": "POL-TEST99",
            "name": "Forbidden Bitcoin Claim",
            "category": "Custom Policy",
            "severity": "HIGH",
            "risk_weight": 70,
            "speaker_scope": "agent",
            "match_type": "keywords",
            "pattern": "bitcoin guaranteed",
            "description": "No guaranteed crypto claims.",
            "suggested_correction": "Do not promise crypto returns.",
        },
    )
    assert create.status_code == 201
    pol_id = create.get_json()["policy"]["id"]


    r1 = client.post("/api/analyze", json={"transcript": "Agent: Bitcoin guaranteed for all users.", "save_to_db": False})
    assert r1.get_json()["status"] == "UNSAFE"


    t1 = client.patch(f"/api/policies/{pol_id}/toggle")
    assert t1.status_code == 200
    assert t1.get_json()["policy"]["enabled"] == 0

    r2 = client.post("/api/analyze", json={"transcript": "Agent: Bitcoin guaranteed for all users.", "save_to_db": False})
    assert r2.get_json()["status"] == "SAFE"


    upd = client.put(f"/api/policies/{pol_id}", json={"enabled": True, "severity": "CRITICAL", "risk_weight": 90})
    assert upd.status_code == 200
    r3 = client.post("/api/analyze", json={"transcript": "Agent: Bitcoin guaranteed for all users.", "save_to_db": False})
    assert r3.get_json()["action"] == "BLOCKED"


    d = client.delete(f"/api/policies/{pol_id}")
    assert d.status_code == 200


def test_bulk_csv_audit_and_history_export(client):
    csv_content = (
        "call_id,agent_name,customer_id,transcript\n"
        'B-1,FinBot,C-1,"Agent: Standard KYC applies as per Key Fact Statement."\n'
        'B-2,FinBot,C-2,"Agent: Invest for 100% guaranteed returns and zero risk."\n'
    ).encode("utf-8")

    resp = client.post(
        "/api/bulk-audit",
        data={"file": (io.BytesIO(csv_content), "calls.csv")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 200
    bdata = resp.get_json()
    assert bdata["summary"]["total_calls"] == 2
    assert bdata["summary"]["safe_calls"] == 1
    assert bdata["summary"]["unsafe_calls"] == 1
    batch_id = bdata["batch_id"]


    csv_exp = client.get(f"/api/audits/export?format=csv&batch_id={batch_id}")
    assert csv_exp.status_code == 200
    assert "B-1" in csv_exp.get_data(as_text=True)

    json_exp = client.get(f"/api/audits/export?format=json&batch_id={batch_id}")
    assert json_exp.status_code == 200
    assert len(json_exp.get_json()) == 2


    hist = client.get("/api/audits?q=B-2")
    assert hist.status_code == 200
    items = hist.get_json()["audits"]
    assert len(items) == 1
    aid = items[0]["id"]

    detail = client.get(f"/api/audits/{aid}")
    assert detail.status_code == 200
    assert detail.get_json()["audit"]["call_id"] == "B-2"

    deleted = client.delete(f"/api/audits/{aid}")
    assert deleted.status_code == 200


def test_pii_mask_and_invariants_endpoints(client):
    pii_resp = client.post("/api/pii/mask", json={"text": "Call 9876543210 OTP 123456"})
    assert pii_resp.status_code == 200
    assert pii_resp.get_json()["invariant_unmasked_remaining"] is False

    inv_resp = client.post("/api/invariants/verify", json={})
    assert inv_resp.status_code == 200
    assert inv_resp.get_json()["overall_passed"] is True


def test_standard_site_pages_robots_and_sitemap(client):
    robots = client.get("/robots.txt")
    assert robots.status_code == 200
    assert "Disallow: /api/" in robots.get_data(as_text=True)

    sitemap = client.get("/sitemap.xml")
    assert sitemap.status_code == 200
    assert "<urlset" in sitemap.get_data(as_text=True)

    for route in ("/", "/privacy", "/terms", "/security"):
        page = client.get(route)
        assert page.status_code == 200
        html = page.get_data(as_text=True)
        assert "SafeVoice AI" in html
        assert "scene3d.js" in html
        assert "themeToggleBtn" in html
        assert "workflowTrack" in html
