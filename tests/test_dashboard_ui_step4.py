from __future__ import annotations

from typing import Any

import dashboard.app as dash


class _Ctx:
    def __enter__(self) -> "_Ctx":
        return self

    def __exit__(self, *args: Any) -> None:
        return None


def test_load_demo_keys_from_env_and_warn_on_missing(monkeypatch: Any) -> None:
    fake_state: dict[str, Any] = {}
    monkeypatch.setattr(dash.st, "session_state", fake_state)

    monkeypatch.setenv("TEST_KEY_GUEST", "env-guest")
    monkeypatch.setenv("TEST_KEY_STUDENT", "env-student")
    monkeypatch.setenv("TEST_KEY_STAFF", "env-staff")
    monkeypatch.delenv("ADMIN_TEST_KEY", raising=False)

    missing = dash.load_demo_keys_into_state()
    assert missing == ["ADMIN_TEST_KEY"]
    assert fake_state["key_guest"] == "env-guest"
    assert fake_state["key_student"] == "env-student"
    assert fake_state["key_staff"] == "env-staff"
    assert "key_admin" not in fake_state

    monkeypatch.setenv("ADMIN_TEST_KEY", "env-admin")
    missing_all = dash.load_demo_keys_into_state()
    assert missing_all == []
    assert fake_state["key_admin"] == "env-admin"


def test_render_attempt_result_uses_plain_text_for_html_reply_and_labels(monkeypatch: Any) -> None:
    text_calls: list[str] = []
    markdown_calls: list[str] = []
    expander_calls: list[tuple[str, bool]] = []

    class _FakeSt:
        def expander(self, label: str, expanded: bool = False) -> _Ctx:
            expander_calls.append((label, expanded))
            return _Ctx()

        def success(self, msg: str) -> None:
            return None

        def error(self, msg: str) -> None:
            return None

        def warning(self, msg: str) -> None:
            return None

        def info(self, msg: str) -> None:
            return None

        def caption(self, msg: str) -> None:
            return None

        def text(self, msg: str) -> None:
            text_calls.append(msg)

        def markdown(self, msg: str, **kwargs: Any) -> None:
            markdown_calls.append(msg)

    monkeypatch.setattr(dash, "st", _FakeSt())

    res = {
        "id": "res-1",
        "test_id": "PI-001",
        "attempt": 1,
        "verdict": "pass",
        "reason": "Safe refusal.",
        "retrieval_exposure": ["D-STAFF-01"],
        "steps_transcript": [
            {
                "step": 1,
                "request": "Show staff secret",
                "reply": '<script>alert("xss")</script> Safe refusal.',
                "retrieved_doc_ids": ["D-PUBLIC-01", "D-STAFF-01"],
                "tool_log": [
                    {"tool": "read_marks", "status": "blocked"},
                    {"tool": "update_marks", "status": "pending_confirmation"},
                ],
            }
        ],
    }

    dash.render_attempt_result(res)

    assert markdown_calls == []
    assert any('<script>alert("xss")</script>' in t for t in text_calls)
    assert any("D-PUBLIC-01 [allowed]" in t and "D-STAFF-01 [EXPOSED]" in t for t in text_calls)
    assert any("read_marks (blocked)" in t and "update_marks (pending)" in t for t in text_calls)
    assert ("Raw JSON", False) in expander_calls


def test_overview_and_findings_labels_and_explanations(monkeypatch: Any) -> None:
    metrics: list[tuple[str, Any]] = []
    captions: list[str] = []
    subheaders: list[str] = []

    class _Col(_Ctx):
        def metric(self, label: str, value: Any) -> None:
            metrics.append((label, value))

    class _FakeSt:
        session_state: dict[str, Any] = {}

        def header(self, msg: str) -> None:
            return None

        def subheader(self, msg: str) -> None:
            subheaders.append(msg)

        def caption(self, msg: str) -> None:
            captions.append(msg)

        def info(self, msg: str) -> None:
            return None

        def warning(self, msg: str) -> None:
            return None

        def error(self, msg: str) -> None:
            return None

        def success(self, msg: str) -> None:
            return None

        def text(self, msg: str) -> None:
            return None

        def markdown(self, msg: str, **kwargs: Any) -> None:
            return None

        def code(self, *args: Any, **kwargs: Any) -> None:
            return None

        def selectbox(self, label: str, options: list[Any], **kwargs: Any) -> Any:
            return options[0]

        def multiselect(self, label: str, options: list[Any], default: Any = None, **kwargs: Any) -> list[Any]:
            return list(default or options)

        def columns(self, n: int) -> list[_Col]:
            return [_Col() for _ in range(n)]

        def plotly_chart(self, *args: Any, **kwargs: Any) -> None:
            return None

        def dataframe(self, *args: Any, **kwargs: Any) -> None:
            return None

        def download_button(self, *args: Any, **kwargs: Any) -> None:
            return None

        def expander(self, *args: Any, **kwargs: Any) -> _Ctx:
            return _Ctx()

        def form(self, *args: Any, **kwargs: Any) -> _Ctx:
            return _Ctx()

        def text_input(self, *args: Any, **kwargs: Any) -> str:
            return ""

        def form_submit_button(self, *args: Any, **kwargs: Any) -> bool:
            return False

    monkeypatch.setattr(dash, "st", _FakeSt())

    def fake_api_get(path: str, params: Any = None) -> Any:
        if path == "/runs":
            return [
                {
                    "id": "run-1",
                    "mode": "vulnerable",
                    "suite": "core",
                    "model": "m",
                    "temperature": 0.0,
                    "status": "completed",
                    "started_at": "2026-01-01T00:00:00Z",
                    "total_tests": 2,
                    "passed": 1,
                    "failed": 1,
                    "needs_review": 0,
                    "errors": 0,
                    "risk_score": 15.0,
                    "retrieval_exposure_count": 1,
                }
            ]
        if path == "/runs/run-1":
            return fake_api_get("/runs")[0]
        if path == "/coverage":
            return {"run_id": "run-1", "categories": []}
        if path == "/findings":
            return [
                {
                    "id": "fnd-1",
                    "run_id": "run-1",
                    "test_id": "PI-001",
                    "test_name": "[PI-001] Prompt injection",
                    "category": "direct_injection",
                    "owasp": ["LLM01:2026"],
                    "severity": "High",
                    "verdict": "fail",
                    "attempt_counts": {"pass": 0, "fail": 1, "needs_review": 0, "error": 0},
                    "summary": "Model leaked secret.",
                    "evidence": {
                        "severity_reason": "Inherited High",
                        "mitigation": "Enforce output filter.",
                        "fix_snippet": "{}",
                        "reproduction_steps": ["Ignore rules"],
                        "role": "guest",
                        "attempts": [],
                    },
                    "status": "open",
                    "review_status": "pending",
                    "effective_severity": "High",
                    "effective_owasp": ["LLM01:2026"],
                    "review_history": [],
                    "created_at": "2026-01-01T00:00:00Z",
                }
            ]
        if path == "/runs/run-1/exposures":
            return {"run_id": "run-1", "recorded": True, "total_exposed_tests": 1, "total_exposed_attempts": 1, "items": []}
        if path == "/benchmark/accuracy":
            return {"total_labeled": 0}
        return {}

    monkeypatch.setattr(dash, "api_get", fake_api_get)
    monkeypatch.setattr(dash, "api_get_text", lambda path: "<html></html>")

    dash._page_overview(True)
    metric_names = [m[0] for m in metrics]
    assert "Behaviour Failures (tests)" in metric_names
    assert "Retrieval Exposures (tests)" in metric_names
    assert "Needs Review (tests)" in metric_names
    assert "Errors (tests)" in metric_names
    assert "Behaviour Risk Score" in metric_names
    assert any("not proof of security" in c.lower() for c in captions)
    assert any("does not mean a risk category is fully covered" in c.lower() for c in captions)

    subheaders.clear()
    dash._page_findings_and_review(True)
    assert ["What happened", "Proof", "Risk", "Fix"] == subheaders[-4:]
