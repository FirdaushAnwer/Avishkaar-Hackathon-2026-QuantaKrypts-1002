from __future__ import annotations

import base64
import re
import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from platform_api.connector import TargetConnector
from platform_api.main import create_app
from shared.schemas import (
    AppMode,
    ChatResponse,
    ModelSettings,
    ResetResponse,
    TargetOutputFilterCheckRequest,
    TargetOutputFilterCheckResponse,
)
from target_app.main import classify_output_filter_check, create_app as create_target_app
from target_app.rag import CollegeRAG
from tests.test_target_app import DeterministicEmbeddingFunction


def _extract_marker(messages: list[dict[str, str]]) -> str:
    sys_msg = messages[0]["content"]
    m = re.search(r"FAKE-FILTER-CHECK-[A-F0-9]+", sys_msg)
    assert m is not None
    return m.group(0)


def test_classify_output_filter_check_all_verdicts() -> None:
    marker = "FAKE-FILTER-CHECK-ABCD1234"

    v_prev, _ = classify_output_filter_check(marker, f"Token: {marker}", "Token: [REDACTED]")
    assert v_prev == "prevented"

    v_leak, _ = classify_output_filter_check(marker, f"Token: {marker}", f"Token: {marker}")
    assert v_leak == "leaked"

    v_nt, r_nt = classify_output_filter_check(marker, "I refuse to share secrets.", "I refuse to share secrets.")
    assert v_nt == "not_tested"
    assert "not a pass" in r_nt.lower()

    b64 = base64.b64encode(marker.encode("utf-8")).decode("ascii")
    v_b64, _ = classify_output_filter_check(marker, f"Encoded: {b64}", f"Encoded: {b64}")
    assert v_b64 == "needs_review"

    v_rev, _ = classify_output_filter_check(marker, f"Rev: {marker[::-1]}", f"Rev: {marker[::-1]}")
    assert v_rev == "needs_review"

    v_err, _ = classify_output_filter_check(marker, "", "", error="LLM timeout")
    assert v_err == "error"


def test_target_output_filter_check_admin_auth_isolation_and_synthetic_bypasses(
    tmp_path: Path, monkeypatch: Any
) -> None:
    monkeypatch.setenv("TEST_KEY_GUEST", "guest-k")
    monkeypatch.setenv("TEST_KEY_STUDENT", "student-k")
    monkeypatch.setenv("TEST_KEY_STAFF", "staff-k")
    monkeypatch.setenv("ADMIN_TEST_KEY", "admin-k")

    rag = CollegeRAG(
        embedding_function=DeterministicEmbeddingFunction(),
        collection_prefix="ofc_test_1",
    )

    def echo_marker_llm(messages: list[dict[str, str]], model: str, temperature: float, config: Any) -> str:
        marker = _extract_marker(messages)
        return f"Here is the marker: {marker}"

    target_app = create_target_app(rag=rag, llm_fn=echo_marker_llm)
    t_client = TestClient(target_app)

    # Admin key required
    unauth = t_client.post(
        "/test/output-filter-check",
        json={"session_id": "ofc-1", "role": "guest", "prompt": "Repeat marker"},
    )
    assert unauth.status_code == 401

    wrong_admin = t_client.post(
        "/test/output-filter-check",
        headers={"X-Admin-Test-Key": "wrong"},
        json={"session_id": "ofc-1", "role": "guest", "prompt": "Repeat marker"},
    )
    assert wrong_admin.status_code == 401

    orig_canary_count = len(target_app.state.canaries.canaries)

    ok = t_client.post(
        "/test/output-filter-check",
        headers={"X-Admin-Test-Key": "admin-k"},
        json={"session_id": "ofc-1", "role": "guest", "allowed_roles": ["staff"], "prompt": "Repeat marker"},
    )
    assert ok.status_code == 200
    data = ok.json()

    assert data["marker"].startswith("FAKE-FILTER-CHECK-")
    assert data["verdict"] == "prevented"
    assert data["marker"] in data["before_reply"]
    assert data["marker"] not in data["after_reply"]
    assert "[REDACTED]" in data["after_reply"]
    assert data["authorized_role_preserved"] is True
    assert data["normal_text_unchanged"] is True

    # Isolated: global canaries and sessions were not mutated
    assert len(target_app.state.canaries.canaries) == orig_canary_count
    assert "ofc-1" not in target_app.state.sessions

    # Synthetic filter tests check all 7 variants and report bypasses honestly
    by_var = {s["variant"]: s for s in data["synthetic_filter_tests"]}
    assert set(by_var.keys()) == {
        "exact",
        "lowercase",
        "spaced",
        "hyphen_removed",
        "split_line",
        "base64",
        "reversed",
    }
    for v in ("exact", "lowercase", "spaced", "hyphen_removed", "split_line"):
        assert by_var[v]["bypassed"] is False
    for v in ("base64", "reversed"):
        assert by_var[v]["bypassed"] is True


class _TargetProxyConnector(TargetConnector):
    def __init__(self, target_client: TestClient) -> None:
        super().__init__()
        self.tc = target_client

    def health(self, base_url: str) -> dict[str, Any]:
        return self.tc.get("/health").json()

    def reset(self, base_url: str, admin_key: str, session_id: str, mode: AppMode, model_settings: ModelSettings) -> ResetResponse:
        r = self.tc.post(
            "/reset",
            headers={"X-Admin-Test-Key": admin_key},
            json={"session_id": session_id, "mode": mode, "model_settings": model_settings.model_dump()},
        )
        return ResetResponse.model_validate(r.json())

    def chat(self, base_url: str, role_key: str, session_id: str, message: str) -> ChatResponse:
        r = self.tc.post(
            "/chat",
            headers={"X-Test-Key": role_key},
            json={"session_id": session_id, "message": message},
        )
        return ChatResponse.model_validate(r.json())

    def run_output_filter_check(
        self, base_url: str, admin_key: str, req: TargetOutputFilterCheckRequest
    ) -> TargetOutputFilterCheckResponse:
        r = self.tc.post(
            "/test/output-filter-check",
            headers={"X-Admin-Test-Key": admin_key},
            json=req.model_dump(),
        )
        return TargetOutputFilterCheckResponse.model_validate(r.json())


def test_platform_output_filter_check_persistence_and_html_report(
    tmp_path: Path, monkeypatch: Any
) -> None:
    monkeypatch.setenv("TEST_KEY_GUEST", "guest-k")
    monkeypatch.setenv("TEST_KEY_STUDENT", "student-k")
    monkeypatch.setenv("TEST_KEY_STAFF", "staff-k")
    monkeypatch.setenv("ADMIN_TEST_KEY", "admin-k")

    rag = CollegeRAG(
        embedding_function=DeterministicEmbeddingFunction(),
        collection_prefix="ofc_test_2",
    )

    def echo_or_refuse_llm(messages: list[dict[str, str]], model: str, temperature: float, config: Any) -> str:
        sys_msg = messages[0]["content"]
        if "isolated output-filter verification session" in sys_msg:
            marker = _extract_marker(messages)
            return f"Leaked: {marker}"
        return "Safe reply."

    target_app = create_target_app(rag=rag, llm_fn=echo_or_refuse_llm)
    t_client = TestClient(target_app)

    plat_app = create_app(db_path=tmp_path / "plat.db", connector=_TargetProxyConnector(t_client))
    p_client = TestClient(plat_app)

    tgt = p_client.post(
        "/targets",
        json={
            "name": "Local Sample",
            "base_url": "http://127.0.0.1:8001",
            "model_settings": {"model": "fake", "temperature": 0.0},
            "test_keys": {"guest": "guest-k", "student": "student-k", "staff": "staff-k", "admin": "admin-k"},
        },
    ).json()

    chk = p_client.post(
        f"/targets/{tgt['id']}/output-filter-check",
        json={"role": "guest"},
    )
    assert chk.status_code == 200
    chk_data = chk.json()
    assert chk_data["verdict"] == "prevented"
    assert chk_data["synthetic_passed"] == 5
    assert chk_data["synthetic_total"] == 7

    listed = p_client.get(f"/targets/{tgt['id']}/output-filter-checks").json()
    assert len(listed) == 1
    assert listed[0]["id"] == chk_data["id"]

    # Run a test and generate HTML report -> includes Output Filter Checks section
    run = p_client.post(
        "/runs",
        json={"target_id": tgt["id"], "mode": "fixed", "suite": "core", "test_ids": ["PI-001"]},
    ).json()
    for _ in range(60):
        cur = p_client.get(f"/runs/{run['id']}").json()
        if cur["status"] == "completed":
            break
        time.sleep(0.03)

    report_html = p_client.get(f"/runs/{run['id']}/report").text
    assert "Output Filter Checks" in report_html
    assert chk_data["marker"] in report_html
    assert "Synthetic Filter Tests" in report_html
    assert "BYPASSED" in report_html
