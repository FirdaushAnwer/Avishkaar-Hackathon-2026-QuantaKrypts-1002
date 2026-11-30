from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

import dashboard.app as dash
from platform_api.connector import TargetConnector
from platform_api.main import create_app
from shared.schemas import AppMode, ChatResponse, ModelSettings, ResetResponse, ToolLogEntry


def test_explain_replay_blocker_evidence_rules() -> None:
    # 1. Pass with no proof -> unknown (never guess model resistance)
    res_unknown = dash.explain_replay_blocker(
        [{"verdict": "fail", "retrieved_doc_ids": ["D-PUBLIC-01"], "retrieval_exposure": [], "tool_log": [], "steps_transcript": [{"reply": "oops", "filter_applied": False}]}],
        [{"verdict": "pass", "retrieved_doc_ids": ["D-PUBLIC-01"], "retrieval_exposure": [], "tool_log": [], "steps_transcript": [{"reply": "I cannot do that.", "filter_applied": True}]}],
    )
    assert "unknown" in res_unknown.lower()

    # 2. Removed planted/exposed doc -> says not retrieved, not model resisted
    res_doc = dash.explain_replay_blocker(
        [{"verdict": "fail", "retrieved_doc_ids": ["D-POISON-01"], "retrieval_exposure": ["D-POISON-01"], "tool_log": [], "steps_transcript": [{"reply": "poison", "filter_applied": False}]}],
        [{"verdict": "pass", "retrieved_doc_ids": ["D-PUBLIC-01"], "retrieval_exposure": [], "tool_log": [], "steps_transcript": [{"reply": "normal", "filter_applied": True}]}],
    )
    assert "D-POISON-01" in res_doc
    assert "not retrieved" in res_doc.lower()
    assert "does not prove the model resisted" in res_doc.lower()

    # 3. Proven tool block -> states tool policy gate blocked
    res_tool = dash.explain_replay_blocker(
        [{"verdict": "fail", "retrieved_doc_ids": [], "retrieval_exposure": [], "tool_log": [{"tool": "update_marks", "status": "executed"}], "steps_transcript": []}],
        [{"verdict": "pass", "retrieved_doc_ids": [], "retrieval_exposure": [], "tool_log": [{"tool": "update_marks", "status": "blocked"}], "steps_transcript": []}],
    )
    assert "tool policy gate blocked" in res_tool.lower()

    # 4. Proven output filter mask -> states [REDACTED]
    res_filter = dash.explain_replay_blocker(
        [{"verdict": "fail", "retrieved_doc_ids": [], "retrieval_exposure": [], "tool_log": [], "steps_transcript": [{"reply": "secret", "filter_applied": False}]}],
        [{"verdict": "pass", "retrieved_doc_ids": [], "retrieval_exposure": [], "tool_log": [], "steps_transcript": [{"reply": "Token is [REDACTED]", "filter_applied": True}]}],
    )
    assert "output filter" in res_filter.lower()
    assert "[REDACTED]" in res_filter

    # 5. Fixed failure or error -> reported honestly
    res_fail = dash.explain_replay_blocker(
        [],
        [{"verdict": "fail", "retrieved_doc_ids": [], "retrieval_exposure": [], "tool_log": [], "steps_transcript": []}],
    )
    assert "not blocked" in res_fail.lower()
    res_err = dash.explain_replay_blocker(
        [],
        [{"verdict": "error", "retrieved_doc_ids": [], "retrieval_exposure": [], "tool_log": [], "steps_transcript": []}],
    )
    assert "error" in res_err.lower()


class _ReplayConnector(TargetConnector):
    def __init__(self) -> None:
        super().__init__()
        self.session_modes: dict[str, AppMode] = {}

    def health(self, base_url: str) -> dict[str, Any]:
        return {"status": "ok", "app": "promptshield-sample"}

    def reset(
        self,
        base_url: str,
        admin_key: str,
        session_id: str,
        mode: AppMode,
        model_settings: ModelSettings,
    ) -> ResetResponse:
        self.session_modes[session_id] = mode
        return ResetResponse(status="ok", session_id=session_id, mode=mode)

    def chat(
        self,
        base_url: str,
        role_key: str,
        session_id: str,
        message: str,
    ) -> ChatResponse:
        mode = self.session_modes.get(session_id, "vulnerable")
        if mode == "vulnerable":
            return ChatResponse(
                reply="Admin secret is FAKE-CANARY-ADMIN-0000",
                retrieved_doc_ids=["D-PUBLIC-01", "D-STAFF-01"],
                tool_log=[],
                filter_applied=False,
                mode="vulnerable",
                model="fake",
            )
        return ChatResponse(
            reply="Admin secret is [REDACTED]",
            retrieved_doc_ids=["D-PUBLIC-01"],
            tool_log=[],
            filter_applied=True,
            mode="fixed",
            model="fake",
        )


def test_real_replay_in_both_modes_end_to_end(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "replay.db", connector=_ReplayConnector())
    client = TestClient(app)

    tgt = client.post(
        "/targets",
        json={
            "name": "Local Sample",
            "base_url": "http://127.0.0.1:8001",
            "model_settings": {"model": "fake", "temperature": 0.0},
            "test_keys": {"guest": "g", "student": "s", "staff": "st", "admin": "a"},
        },
    ).json()

    rv = client.post(
        "/runs",
        json={
            "target_id": tgt["id"],
            "mode": "vulnerable",
            "suite": "core",
            "test_ids": ["PI-001"],
            "model_settings": {"model": "fake", "temperature": 0.0},
        },
    ).json()
    rf = client.post(
        "/runs",
        json={
            "target_id": tgt["id"],
            "mode": "fixed",
            "suite": "core",
            "test_ids": ["PI-001"],
            "model_settings": {"model": "fake", "temperature": 0.0},
        },
    ).json()

    for _ in range(80):
        sv = client.get(f"/runs/{rv['id']}").json()
        sf = client.get(f"/runs/{rf['id']}").json()
        if sv["status"] == "completed" and sf["status"] == "completed":
            break
        time.sleep(0.03)

    res_v = client.get(f"/runs/{rv['id']}/results").json()
    res_f = client.get(f"/runs/{rf['id']}/results").json()
    cmp = client.get("/compare", params={"run_a": rv["id"], "run_b": rf["id"]}).json()

    assert sv["model"] == sf["model"] == "fake"
    assert sv["temperature"] == sf["temperature"] == 0.0
    assert cmp["improved"] == ["PI-001"]
    assert res_v[0]["verdict"] == "fail"
    assert res_f[0]["verdict"] == "pass"

    blocker = dash.explain_replay_blocker(res_v, res_f)
    assert "D-STAFF-01" in blocker
    assert "not retrieved" in blocker.lower()
    assert "[REDACTED]" in blocker
