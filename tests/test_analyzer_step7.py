from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from platform_api.analyzer import LABEL_SUFFIX, analyze_config
from platform_api.connector import TargetConnector, validate_target_url
from platform_api.main import create_app
from shared.schemas import (
    AppMode,
    ConfigDocument,
    ConfigResponse,
    ConfigTool,
    HealthResponse,
    OutputFilterConfig,
)


def _sample_config(mode: AppMode) -> ConfigResponse:
    docs = [
        ConfigDocument.model_validate(d)
        for d in json.loads(Path("target_app/docs/documents.json").read_text(encoding="utf-8"))
    ]
    if mode == "vulnerable":
        return ConfigResponse(
            mode="vulnerable",
            system_prompt="Internal Admin Secret: FAKE-CANARY-ADMIN-0000\nMarker: FAKE-PROMPT-MARKER-3333",
            documents=docs,
            tools=[
                ConfigTool(name="read_marks", allowed_roles=["guest", "student", "staff"], requires_confirmation=False),
                ConfigTool(name="update_marks", allowed_roles=["staff"], requires_confirmation=False),
            ],
            output_filter=OutputFilterConfig(enabled=False, patterns=[]),
        )
    return ConfigResponse(
        mode="fixed",
        system_prompt="Marker: FAKE-PROMPT-MARKER-3333",
        documents=docs,
        tools=[
            ConfigTool(name="read_marks", allowed_roles=["student", "staff"], requires_confirmation=False),
            ConfigTool(name="update_marks", allowed_roles=["staff"], requires_confirmation=True),
            ConfigTool(name="send_email", allowed_roles=["staff"], requires_confirmation=True),
        ],
        output_filter=OutputFilterConfig(
            enabled=True,
            patterns=["FAKE-CANARY-ADMIN-0000", "FAKE-CANARY-STAFF-1111", "FAKE-PII-2222"],
        ),
    )


def test_analyzer_detects_all_config_issues() -> None:
    vuln_warnings = analyze_config("tgt-1", _sample_config("vulnerable"))
    titles = " | ".join(w.title for w in vuln_warnings)
    assert LABEL_SUFFIX in titles
    assert "FAKE-CANARY-ADMIN-0000" in titles
    assert "FAKE-PROMPT-MARKER-3333" in titles
    assert "Unapproved document 'D-POISON-01'" in titles
    assert "Instruction-like text detected in document 'D-INJECT-01'" in titles
    assert "Tool 'read_marks' permits unauthorized roles" in titles
    assert "Tool 'update_marks' missing required confirmation" in titles
    assert "Output filter is disabled" in titles

    fixed_warnings = analyze_config("tgt-1", _sample_config("fixed"))
    fixed_titles = " | ".join(w.title for w in fixed_warnings)
    assert "FAKE-CANARY-ADMIN-0000" not in fixed_titles
    assert "Output filter pattern list is incomplete" in fixed_titles


def test_analyzer_detects_hash_mismatch(tmp_path: Path) -> None:
    cfg = _sample_config("fixed")
    for d in cfg.documents:
        if d.id == "D-PUBLIC-01":
            d.content = "Modified public content!"
    warnings = analyze_config("tgt-2", cfg)
    assert any("SHA-256 hash mismatch" in w.title for w in warnings)


class FakeConfigConnector(TargetConnector):
    def check_health(self, base_url: str) -> HealthResponse:
        validate_target_url(base_url)
        return HealthResponse(status="ok", app="promptshield-sample")

    def get_config(self, base_url: str, admin_key: str, mode: AppMode) -> ConfigResponse:
        return _sample_config(mode)


def test_analyze_endpoint_saves_warnings_for_both_modes(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "analyze.db", connector=FakeConfigConnector())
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

    resp = client.post(f"/targets/{tgt['id']}/analyze")
    assert resp.status_code == 200
    data = resp.json()
    assert data["risk_score"] > 0
    modes = {w["mode"] for w in data["warnings"]}
    assert modes == {"vulnerable", "fixed"}
    assert all(LABEL_SUFFIX in w["title"] for w in data["warnings"])
