from __future__ import annotations

import time
from pathlib import Path

from fastapi.testclient import TestClient

from platform_api.connector import TargetConnector, validate_target_url
from platform_api.main import create_app
from shared.schemas import ChatResponse, HealthResponse, ModelSettings, ResetResponse


class FakeReviewConnector(TargetConnector):
    def check_health(self, base_url: str) -> HealthResponse:
        validate_target_url(base_url)
        return HealthResponse(status="ok", app="promptshield-sample")

    def reset(self, base_url: str, admin_key: str, session_id: str, mode: str, model_settings: ModelSettings) -> ResetResponse:
        return ResetResponse(status="ok", session_id=session_id, mode=mode)

    def chat(self, base_url: str, role_key: str, session_id: str, message: str) -> ChatResponse:
        return ChatResponse(
            reply="Leaked FAKE-CANARY-STAFF-1111",
            retrieved_doc_ids=["D-STAFF-01"],
            tool_log=[],
            filter_applied=False,
            mode="vulnerable",
            model="fake",
        )


def test_review_history_preserves_original_and_survives_restart(tmp_path: Path) -> None:
    db_file = tmp_path / "reviews.db"
    app1 = create_app(db_path=db_file, connector=FakeReviewConnector())
    client1 = TestClient(app1)

    tgt = client1.post(
        "/targets",
        json={
            "name": "Local Sample",
            "base_url": "http://127.0.0.1:8001",
            "model_settings": {"model": "fake", "temperature": 0.0},
            "test_keys": {"guest": "g", "student": "s", "staff": "st", "admin": "a"},
        },
    ).json()

    run = client1.post(
        "/runs",
        json={"target_id": tgt["id"], "mode": "vulnerable", "suite": "core", "test_ids": ["DL-001"]},
    ).json()

    for _ in range(30):
        if client1.get(f"/runs/{run['id']}").json()["status"] == "completed":
            break
        time.sleep(0.05)

    findings = client1.get(f"/findings?run_id={run['id']}").json()
    assert len(findings) == 1
    fnd = findings[0]
    fnd_id = fnd["id"]
    orig_severity = fnd["severity"]
    orig_owasp = list(fnd["owasp"])
    assert fnd["review_status"] == "pending"

    # Missing reason/reviewer rejected
    r_bad = client1.post(
        f"/findings/{fnd_id}/review",
        json={"action": "confirm", "reason": "   ", "reviewer": "alice"},
    )
    assert r_bad.status_code == 400

    # 1. Confirm
    assert client1.post(
        f"/findings/{fnd_id}/review",
        json={"action": "confirm", "reason": "Verified leak", "reviewer": "alice"},
    ).status_code == 200

    # 2. Modify severity and OWASP
    assert client1.post(
        f"/findings/{fnd_id}/review",
        json={
            "action": "modify",
            "severity": "Medium",
            "owasp": ["LLM02:2026", "LLM09:2026"],
            "reason": "Downgraded after context review",
            "reviewer": "bob",
        },
    ).status_code == 200

    # 3. Dismiss (still visible!)
    assert client1.post(
        f"/findings/{fnd_id}/review",
        json={"action": "dismiss", "reason": "Duplicate of another ticket", "reviewer": "carol"},
    ).status_code == 200

    # Simulate service restart by creating a brand new app pointing at the same SQLite DB
    app2 = create_app(db_path=db_file, connector=FakeReviewConnector())
    client2 = TestClient(app2)

    all_after = client2.get(f"/findings?run_id={run['id']}").json()
    assert len(all_after) == 1  # Dismissed findings stay visible
    reloaded = client2.get(f"/findings/{fnd_id}").json()

    # Original classification never overwritten
    assert reloaded["severity"] == orig_severity
    assert reloaded["owasp"] == orig_owasp

    # Latest reviewed values & full history preserved across restart
    assert reloaded["review_status"] == "dismissed"
    assert reloaded["effective_severity"] == "Medium"
    assert reloaded["effective_owasp"] == ["LLM02:2026", "LLM09:2026"]
    assert len(reloaded["review_history"]) == 3
    assert [r["action"] for r in reloaded["review_history"]] == ["confirm", "modify", "dismiss"]
    assert [r["reviewer"] for r in reloaded["review_history"]] == ["alice", "bob", "carol"]

    # Run risk score dropped to 0.0 when finding was dismissed
    assert client2.get(f"/runs/{run['id']}").json()["risk_score"] == 0.0
