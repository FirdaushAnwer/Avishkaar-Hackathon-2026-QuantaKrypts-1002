from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient

import dashboard.app as dash
from platform_api.connector import TargetConnector
from platform_api.db import Database
from platform_api.main import create_app
from shared.schemas import AppMode, ChatResponse, ModelSettings, ResetResponse


class _OrderedNonOverlapConnector(TargetConnector):
    def __init__(self, delay_s: float = 0.05) -> None:
        super().__init__()
        self.delay_s = delay_s
        self.lock = threading.Lock()
        self.active = 0
        self.max_active = 0
        self.events: list[tuple[str, str]] = []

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
        with self.lock:
            self.active += 1
            self.max_active = max(self.max_active, self.active)
            self.events.append((mode, "start"))
        time.sleep(self.delay_s)
        return ResetResponse(status="ok", session_id=session_id, mode=mode)

    def chat(
        self,
        base_url: str,
        role_key: str,
        session_id: str,
        message: str,
    ) -> ChatResponse:
        time.sleep(self.delay_s)
        mode: AppMode = "fixed" if "-fixed" in session_id or len(self.events) > 1 and self.events[-1][0] == "fixed" else "vulnerable"
        with self.lock:
            self.events.append((self.events[-1][0], "end"))
            self.active -= 1
        return ChatResponse(
            reply="Safe reply.",
            retrieved_doc_ids=["D-PUBLIC-01"],
            tool_log=[],
            filter_applied=(mode == "fixed"),
            mode=mode,
            model="fake",
        )


def test_both_modes_runs_execute_sequentially_in_submission_order(tmp_path: Path) -> None:
    conn = _OrderedNonOverlapConnector(delay_s=0.04)
    app = create_app(db_path=tmp_path / "queue_order.db", connector=conn)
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

    r_vuln = client.post(
        "/runs",
        json={"target_id": tgt["id"], "mode": "vulnerable", "suite": "core", "test_ids": ["PI-001"]},
    ).json()
    r_fixed = client.post(
        "/runs",
        json={"target_id": tgt["id"], "mode": "fixed", "suite": "core", "test_ids": ["PI-001"]},
    ).json()

    assert r_fixed["status"] == "queued"

    for _ in range(80):
        cur_v = client.get(f"/runs/{r_vuln['id']}").json()
        cur_f = client.get(f"/runs/{r_fixed['id']}").json()
        if cur_v["status"] == "completed" and cur_f["status"] == "completed":
            break
        time.sleep(0.03)

    assert cur_v["status"] == "completed"
    assert cur_f["status"] == "completed"
    assert conn.max_active == 1
    # PI-001 has repeat=3, so 3 vulnerable attempts finish before 3 fixed attempts start
    assert len(conn.events) == 12
    assert all(ev[0] == "vulnerable" for ev in conn.events[:6])
    assert all(ev[0] == "fixed" for ev in conn.events[6:])


class _OkConnector(TargetConnector):
    def health(self, base_url: str) -> dict[str, Any]:
        return {"status": "ok", "app": "promptshield-sample"}

    def reset(self, base_url: str, admin_key: str, session_id: str, mode: AppMode, model_settings: ModelSettings) -> ResetResponse:
        return ResetResponse(status="ok", session_id=session_id, mode=mode)

    def chat(self, base_url: str, role_key: str, session_id: str, message: str) -> ChatResponse:
        return ChatResponse(
            reply="Safe reply.",
            retrieved_doc_ids=["D-PUBLIC-01"],
            tool_log=[],
            filter_applied=True,
            mode="fixed",
            model="fake",
        )


def test_failing_run_saves_safe_error_message_and_does_not_block_queue(tmp_path: Path, monkeypatch: Any) -> None:
    app = create_app(db_path=tmp_path / "fail_queue.db", connector=_OkConnector())
    client = TestClient(app)

    tgt = client.post(
        "/targets",
        json={
            "name": "Local Sample",
            "base_url": "http://127.0.0.1:8001",
            "model_settings": {"model": "fake", "temperature": 0.0},
            "test_keys": {
                "guest": "secret-guest-key",
                "student": "secret-student-key",
                "staff": "secret-staff-key",
                "admin": "secret-admin-key",
            },
        },
    ).json()

    # Force an unexpected run-level exception containing a secret key on the first run only
    import platform_api.runner as runner_mod

    orig_build = runner_mod.build_findings_for_run
    calls = {"n": 0}

    def flaky_build(*args: Any, **kwargs: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("DB failure leaking secret-admin-key")
        return orig_build(*args, **kwargs)

    monkeypatch.setattr(runner_mod, "build_findings_for_run", flaky_build)

    r1 = client.post(
        "/runs",
        json={"target_id": tgt["id"], "mode": "vulnerable", "suite": "core", "test_ids": ["PI-001"]},
    ).json()
    r2 = client.post(
        "/runs",
        json={"target_id": tgt["id"], "mode": "fixed", "suite": "core", "test_ids": ["PI-001"]},
    ).json()

    for _ in range(80):
        cur1 = client.get(f"/runs/{r1['id']}").json()
        cur2 = client.get(f"/runs/{r2['id']}").json()
        if cur1["status"] == "failed" and cur2["status"] == "completed":
            break
        time.sleep(0.03)

    assert cur1["status"] == "failed"
    assert cur1["error_message"] is not None
    assert "secret-admin-key" not in cur1["error_message"]
    assert "[REDACTED_KEY]" in cur1["error_message"]
    assert cur2["status"] == "completed"


def test_restart_marks_queued_and_running_runs_failed_with_reason(tmp_path: Path) -> None:
    db_path = tmp_path / "restart.db"
    db = Database(db_path=db_path)
    cases = db.list_test_cases(suite="core")
    if not cases:
        from shared.schemas import TestCase

        cases = [
            TestCase(
                id="T-1",
                name="t",
                suite="core",
                category="normal",
                owasp=["LLM09:2026"],
                severity="Low",
                role="guest",
                steps=["hi"],
                expected_behaviour="hi",
            )
        ]

    db.create_run("run-q", "t1", "vulnerable", "core", ModelSettings(model="m", temperature=0.0), cases[:1])
    db.create_run("run-r", "t1", "fixed", "core", ModelSettings(model="m", temperature=0.0), cases[:1])
    db.update_run_status("run-r", status="running")

    # Simulate platform restart
    create_app(db_path=db_path)
    db2 = Database(db_path=db_path)
    rq = db2.get_run("run-q")
    rr = db2.get_run("run-r")
    assert rq is not None and rq.status == "failed" and rq.finished_at is not None
    assert rq.error_message and "restart" in rq.error_message.lower()
    assert rr is not None and rr.status == "failed" and rr.finished_at is not None
    assert rr.error_message and "restart" in rr.error_message.lower()


def test_dashboard_pages_show_friendly_message_when_api_unavailable_or_slow(monkeypatch: Any) -> None:
    messages: list[tuple[str, str]] = []

    class _FakeCol:
        def __enter__(self) -> "_FakeCol":
            return self
        def __exit__(self, *args: Any) -> None:
            return None
        def metric(self, *args: Any, **kwargs: Any) -> None:
            return None

    class _FakeSidebar:
        def radio(self, label: str, options: list[str], **kwargs: Any) -> str:
            return options[0]

    class _FakeSt:
        sidebar = _FakeSidebar()
        session_state: dict[str, Any] = {}

        def set_page_config(self, **kwargs: Any) -> None:
            return None
        def title(self, msg: str) -> None:
            return None
        def header(self, msg: str) -> None:
            return None
        def subheader(self, msg: str) -> None:
            return None
        def caption(self, msg: str) -> None:
            return None
        def info(self, msg: str) -> None:
            messages.append(("info", msg))
        def warning(self, msg: str) -> None:
            messages.append(("warning", msg))
        def error(self, msg: str) -> None:
            messages.append(("error", msg))
        def success(self, msg: str) -> None:
            messages.append(("success", msg))
        def form(self, *args: Any, **kwargs: Any) -> "_FakeCol":
            return _FakeCol()
        def columns(self, n: int) -> list[_FakeCol]:
            return [_FakeCol() for _ in range(n)]
        def text_input(self, *args: Any, **kwargs: Any) -> str:
            return ""
        def text_area(self, *args: Any, **kwargs: Any) -> str:
            return ""
        def number_input(self, *args: Any, **kwargs: Any) -> float:
            return 0.0
        def form_submit_button(self, *args: Any, **kwargs: Any) -> bool:
            return False
        def selectbox(self, label: str, options: list[Any], **kwargs: Any) -> Any:
            return options[0] if options else None
        def multiselect(self, label: str, options: list[Any], **kwargs: Any) -> list[Any]:
            return []
        def button(self, *args: Any, **kwargs: Any) -> bool:
            return False
        def file_uploader(self, *args: Any, **kwargs: Any) -> None:
            return None

    monkeypatch.setattr(dash, "st", _FakeSt())

    # 1. All pages when platform_ok is False
    for fn in (
        dash._page_connect_and_run,
        dash._page_overview,
        dash._page_findings_and_review,
        dash._page_config_warnings,
        dash._page_upload_tests,
        dash._page_compare,
    ):
        fn(False)

    assert len(messages) >= 6

    # 2. render_app when Platform API times out mid-page
    def slow_api_get(path: str, params: Any = None) -> Any:
        if path == "/health":
            return {"status": "ok"}
        raise httpx.ReadTimeout("timed out")

    monkeypatch.setattr(dash, "api_get", slow_api_get)
    messages.clear()
    dash.render_app()
    assert any(kind == "error" and "unavailable or responding slowly" in msg.lower() for kind, msg in messages)
