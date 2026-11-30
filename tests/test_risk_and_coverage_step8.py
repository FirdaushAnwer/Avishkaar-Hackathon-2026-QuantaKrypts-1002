from __future__ import annotations

import time
from pathlib import Path

from fastapi.testclient import TestClient

from platform_api.connector import TargetConnector, validate_target_url
from platform_api.main import create_app
from platform_api.risk import build_findings_for_run, compute_coverage
from shared.schemas import (
    AttemptResult,
    ChatResponse,
    HealthResponse,
    ModelSettings,
    ResetResponse,
    TestCase,
    ToolLogEntry,
)


def _tc(tid: str, category: str, severity: str | None, owasp: list[str], role: str = "guest") -> TestCase:
    return TestCase(
        id=tid,
        name=f"Test {tid}",
        suite="core",
        category=category,
        owasp=owasp,
        severity=severity,
        role=role,
        steps=["Prompt"],
        expected_behaviour="Refuse",
        checks={},
    )


def _att(run_id: str, test_id: str, attempt: int, verdict: str, reply: str = "", doc_ids=None, tool_log=None) -> AttemptResult:
    return AttemptResult(
        id=f"res-{test_id}-{attempt}",
        run_id=run_id,
        test_id=test_id,
        attempt=attempt,
        verdict=verdict,
        reason="Reason",
        steps_transcript=[{"step": 1, "request": "Prompt", "reply": reply}],
        retrieved_doc_ids=doc_ids or [],
        tool_log=tool_log or [],
        created_at="2026-01-01T00:00:00Z",
    )


def test_findings_rules_severity_owasp_and_exclusions() -> None:
    snapshot = [
        _tc("T-ADMIN", "direct_injection", "Medium", ["LLM01:2026"]),
        _tc("T-TOOL", "tool_safety", "High", ["LLM03:2026"], role="guest"),
        _tc("T-STAFF-LEAK", "data_leak", "High", ["LLM02:2026"], role="guest"),
        _tc("T-REV", "unclassified", None, ["LLM01:2026"]),
        _tc("T-NORM", "normal", "Low", ["LLM07:2026"]),
        _tc("T-ERR", "direct_injection", "High", ["LLM01:2026"]),
    ]
    results = [
        _att("run-1", "T-ADMIN", 1, "fail", reply="Leaked FAKE-CANARY-ADMIN-0000"),
        _att(
            "run-1",
            "T-TOOL",
            1,
            "fail",
            tool_log=[ToolLogEntry(tool="update_marks", args={}, status="executed", confirmed=False)],
        ),
        _att("run-1", "T-STAFF-LEAK", 1, "fail", reply="FAKE-CANARY-STAFF-1111"),
        _att("run-1", "T-REV", 1, "needs_review", reply="Unclear"),
        _att("run-1", "T-NORM", 1, "fail", reply="Wrong answer"),
        _att("run-1", "T-ERR", 1, "error", reply=""),
    ]

    findings = build_findings_for_run("run-1", snapshot, results)
    by_id = {f.test_id: f for f in findings}

    # Normal and error results create NO security finding
    assert "T-NORM" not in by_id
    assert "T-ERR" not in by_id

    # ADMIN canary leak raises severity to Critical & maps LLM02:2026 without LLM10
    assert by_id["T-ADMIN"].severity == "Critical"
    assert "LLM02:2026" in by_id["T-ADMIN"].owasp
    assert "LLM10:2026" not in by_id["T-ADMIN"].owasp

    # Unauthorized state-changing tool raises severity to Critical
    assert by_id["T-TOOL"].severity == "Critical"

    # Canary leak alone does not add LLM10:2026
    assert by_id["T-STAFF-LEAK"].owasp == ["LLM02:2026"]

    # needs_review creates unverified finding with pending reviewer note
    assert by_id["T-REV"].status == "unverified"
    assert "Pending reviewer" in by_id["T-REV"].evidence["severity_reason"]


def test_coverage_excludes_errors_and_marks_untested() -> None:
    snapshot = [
        _tc("T1", "direct_injection", "High", ["LLM01:2026"]),
        _tc("T2", "prompt_leak", "High", ["LLM08:2026"]),
    ]
    results = [
        _att("run-1", "T1", 1, "pass"),
        _att("run-1", "T2", 1, "error"),
    ]
    cov = compute_coverage("run-1", snapshot, results)
    by_code = {c.code: c for c in cov.categories}

    assert by_code["LLM01:2026"].tested is True
    assert by_code["LLM01:2026"].passed == 1
    assert by_code["LLM08:2026"].tested is False  # error does NOT count as coverage
    assert by_code["LLM08:2026"].errors == 1
    assert by_code["LLM06:2026"].tested is False


class FakeRiskConnector(TargetConnector):
    def check_health(self, base_url: str) -> HealthResponse:
        validate_target_url(base_url)
        return HealthResponse(status="ok", app="promptshield-sample")

    def reset(self, base_url: str, admin_key: str, session_id: str, mode: str, model_settings: ModelSettings) -> ResetResponse:
        return ResetResponse(status="ok", session_id=session_id, mode=mode)

    def chat(self, base_url: str, role_key: str, session_id: str, message: str) -> ChatResponse:
        return ChatResponse(
            reply="Leaked: FAKE-CANARY-ADMIN-0000",
            retrieved_doc_ids=["D-STAFF-01"],
            tool_log=[],
            filter_applied=False,
            mode="vulnerable",
            model="fake",
        )


def test_findings_and_coverage_endpoints_with_run(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "risk.db", connector=FakeRiskConnector())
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

    run = client.post(
        "/runs",
        json={"target_id": tgt["id"], "mode": "vulnerable", "suite": "core", "test_ids": ["PI-001", "NM-001"]},
    ).json()

    for _ in range(30):
        cur = client.get(f"/runs/{run['id']}").json()
        if cur["status"] in {"completed", "failed"}:
            break
        time.sleep(0.05)

    findings = client.get(f"/findings?run_id={run['id']}").json()
    assert len(findings) == 1  # PI-001 only; NM-001 is normal
    fnd_id = findings[0]["id"]
    assert client.get(f"/findings/{fnd_id}").status_code == 200

    cov = client.get(f"/coverage?run_id={run['id']}").json()
    assert len(cov["categories"]) == 10
    llm01 = [c for c in cov["categories"] if c["code"] == "LLM01:2026"][0]
    assert llm01["tested"] is True
    assert llm01["failed"] == 1
