from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from dashboard import app as dashboard_app


def test_dashboard_never_renders_model_text_as_html_or_markdown() -> None:
    src = Path("dashboard/app.py").read_text(encoding="utf-8")
    assert "unsafe_allow_html" not in src
    assert "st.markdown" not in src
    assert "st.text(" in src


def test_dashboard_api_error_messages(monkeypatch: pytest.MonkeyPatch) -> None:
    def mock_get(self, url, **kwargs):
        return httpx.Response(
            503,
            json={"detail": "Model unavailable"},
            request=httpx.Request("GET", url),
        )

    monkeypatch.setattr(httpx.Client, "get", mock_get)
    with pytest.raises(RuntimeError, match="Model unavailable"):
        dashboard_app.api_get("/health")
