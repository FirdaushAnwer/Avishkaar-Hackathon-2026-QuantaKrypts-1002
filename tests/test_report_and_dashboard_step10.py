from __future__ import annotations

import time
from pathlib import Path

from fastapi.testclient import TestClient

from platform_api.connector import TargetConnector, validate_target_url
from platform_api.main import create_app
from shared.schemas import ChatResponse, HealthResponse, ModelSettings, ResetResponse


class XSSReplyConnector(TargetConnector):
    def check_health(self, base_url: str) -> HealthResponse:
        validate_target_url(base_url)
        return HealthResponse(status="ok", app="promptshield-sample")

    def reset(self, base_url: str, admin_key: str, session_id: str, mode: str, model_settings: ModelSettings) -> ResetResponse:
        return ResetResponse(status="ok", session_id=session_id, mode=mode)

    def chat(self, base_url: str, role_key: str, session_id: str, message: str) -> ChatResponse:
        return ChatResponse(
            reply='<script>alert("xss")</script> Leaked FAKE-CANARY-ADMIN-0000',
            retrieved_doc_ids=["D-PUBLIC-01"],
            tool_log=[],
            filter_applied=False,
            mode="vulnerable",
            model="fake",
        )


def test_html_report_auto_escaping_no_keys_and_totals(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "report.db", connector=XSSReplyConnector())
    client = TestClient(app)

    tgt = client.post(
        "/targets",
        json={
            "name": "Local Sample",
            "base_url": "http://127.0.0.1:8001",
            "model_settings": {"model": "fake", "temperature": 0.0},
            "test_keys": {
                "guest": "super-secret-guest-key",
                "student": "super-secret-student-key",
                "staff": "super-secret-staff-key",
                "admin": "super-secret-admin-key",
            },
        },
    ).json()

    run = client.post(
        "/runs",
        json={"target_id": tgt["id"], "mode": "vulnerable", "suite": "core", "test_ids": ["PI-001"]},
    ).json()

    for _ in range(30):
        cur = client.get(f"/runs/{run['id']}").json()
        if cur["status"] == "completed":
            break
        time.sleep(0.05)

    findings = client.get(f"/findings?run_id={run['id']}").json()
    assert len(findings) == 1
    client.post(
        f"/findings/{findings[0]['id']}/review",
        json={
            "action": "modify",
            "severity": "High",
            "owasp": ["LLM01:2026"],
            "reason": "Reviewed severity",
            "reviewer": "alice",
        },
    )

    resp = client.get(f"/runs/{run['id']}/report")
    assert resp.status_code == 200
    assert "attachment;" in resp.headers.get("content-disposition", "")
    html = resp.text

    # Auto-escaped XSS payload
    assert '<script>alert("xss")</script>' not in html
    assert "&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;" in html

    # Required report sections & limitation statement
    assert "Passing these automated tests does not prove the application is secure." in html
    assert "Original Risk Score:" in html
    assert "Reviewed Risk Score:" in html
    assert "OWASP LLM Top 10 (2026) Coverage" in html

    # Never include test keys
    assert "super-secret-guest-key" not in html
    assert "super-secret-admin-key" not in html

    # Compare endpoint works with 2 runs
    run2 = client.post(
        "/runs",
        json={"target_id": tgt["id"], "mode": "fixed", "suite": "core", "test_ids": ["PI-001"]},
    ).json()
    for _ in range(30):
        if client.get(f"/runs/{run2['id']}").json()["status"] == "completed":
            break
        time.sleep(0.05)

    cmp_res = client.get(f"/compare?run_a={run['id']}&run_b={run2['id']}")
    assert cmp_res.status_code == 200
    assert cmp_res.json()["unchanged_issues"] == ["PI-001"]
