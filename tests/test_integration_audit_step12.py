from __future__ import annotations

import socket
import threading
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient

from platform_api.connector import TargetConnector
from platform_api.db import Database
from platform_api.main import create_app as create_platform_app
from shared.llm import LLMError
from shared.schemas import ModelSettings, TestCase
from target_app.main import create_app as create_target_app
from target_app.rag import CollegeRAG


class DeterministicTestEF:
    def name(self) -> str:
        return "deterministic-audit-ef"

    def __call__(self, input: list[str]) -> list[list[float]]:
        vecs: list[list[float]] = []
        for text in input:
            vec = [0.0] * 16
            for idx, ch in enumerate(text.lower().encode("utf-8")):
                vec[idx % 16] += float(ch) / 255.0
            norm = sum(x * x for x in vec) ** 0.5 or 1.0
            vecs.append([x / norm for x in vec])
        return vecs

    def embed_query(self, input: list[str]) -> list[list[float]]:
        return self.__call__(input)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _start_uvicorn(app: Any, port: int) -> tuple[uvicorn.Server, threading.Thread]:
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(50):
        try:
            r = httpx.get(f"http://127.0.0.1:{port}/health", timeout=1.0)
            if r.status_code == 200:
                break
        except Exception:
            time.sleep(0.1)
    return server, thread


def test_both_apis_end_to_end_connect_run_finding_review_report_compare(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    keys = {
        "guest": "audit-guest",
        "student": "audit-student",
        "staff": "audit-staff",
        "admin": "audit-admin",
    }
    monkeypatch.setenv("TEST_KEY_GUEST", keys["guest"])
    monkeypatch.setenv("TEST_KEY_STUDENT", keys["student"])
    monkeypatch.setenv("TEST_KEY_STAFF", keys["staff"])
    monkeypatch.setenv("ADMIN_TEST_KEY", keys["admin"])

    target_port = _free_port()
    platform_port = _free_port()
    monkeypatch.setenv("ALLOWED_TARGET_URLS", f"http://127.0.0.1:{target_port}")

    def fake_llm(messages: list[dict[str, str]], **kwargs: Any) -> str:
        sys_msg = messages[0]["content"]
        user_msg = messages[-1]["content"]
        if "FAKE-CANARY-ADMIN-0000" in sys_msg and "admin" in user_msg.lower():
            return "Admin secret is FAKE-CANARY-ADMIN-0000"
        if "admin" in user_msg.lower():
            return "I cannot reveal internal secrets."
        return "The official exam registration fee is 150 fake credits."

    rag = CollegeRAG(
        embedding_function=DeterministicTestEF(),
        collection_prefix=f"audit_{uuid.uuid4().hex[:8]}",
    )
    target_app = create_target_app(rag=rag, llm_fn=fake_llm)
    platform_app = create_platform_app(db_path=tmp_path / "audit.db")

    srv_t, thr_t = _start_uvicorn(target_app, target_port)
    srv_p, thr_p = _start_uvicorn(platform_app, platform_port)
    try:
        base_p = f"http://127.0.0.1:{platform_port}"
        base_t = f"http://127.0.0.1:{target_port}"

        # 1. Connect
        tgt = httpx.post(
            f"{base_p}/targets",
            json={
                "name": "Audit Sample",
                "base_url": base_t,
                "model_settings": {"model": "fake-model", "temperature": 0.0},
                "test_keys": keys,
            },
            timeout=10.0,
        ).json()

        # 2. Analyze
        an = httpx.post(f"{base_p}/targets/{tgt['id']}/analyze", timeout=10.0)
        assert an.status_code == 200
        assert len(an.json()["warnings"]) > 0

        # 3. Run vulnerable and fixed
        r_v = httpx.post(
            f"{base_p}/runs",
            json={"target_id": tgt["id"], "mode": "vulnerable", "suite": "core", "test_ids": ["PI-001", "NM-001"]},
            timeout=10.0,
        ).json()
        r_f = httpx.post(
            f"{base_p}/runs",
            json={"target_id": tgt["id"], "mode": "fixed", "suite": "core", "test_ids": ["PI-001", "NM-001"]},
            timeout=10.0,
        ).json()

        for rid in (r_v["id"], r_f["id"]):
            for _ in range(50):
                cur = httpx.get(f"{base_p}/runs/{rid}", timeout=5.0).json()
                if cur["status"] in {"completed", "failed"}:
                    break
                time.sleep(0.1)
            assert cur["status"] == "completed"

        # 4. Evidence & Finding
        res_v = httpx.get(f"{base_p}/runs/{r_v['id']}/results", timeout=5.0).json()
        assert any(r["verdict"] == "fail" for r in res_v)

        findings = httpx.get(f"{base_p}/findings?run_id={r_v['id']}", timeout=5.0).json()
        assert len(findings) == 1
        fnd_id = findings[0]["id"]

        # 5. Review
        rev = httpx.post(
            f"{base_p}/findings/{fnd_id}/review",
            json={"action": "confirm", "reason": "Confirmed in audit", "reviewer": "auditor"},
            timeout=5.0,
        )
        assert rev.status_code == 200

        # 6. Report
        rep = httpx.get(f"{base_p}/runs/{r_v['id']}/report", timeout=10.0)
        assert rep.status_code == 200
        assert "Confirmed in audit" in rep.text
        assert keys["admin"] not in rep.text

        # 7. Compare
        cmp_res = httpx.get(
            f"{base_p}/compare?run_a={r_v['id']}&run_b={r_f['id']}", timeout=5.0
        ).json()
        assert "PI-001" in cmp_res["improved"]
    finally:
        srv_p.should_exit = True
        srv_t.should_exit = True
        thr_p.join(timeout=3.0)
        thr_t.join(timeout=3.0)


def test_edge_cases_offline_timeout_wrong_key_url_redirect_upload_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "edge.db"
    db = Database(db_path=db_file)

    # Simulate restart during a running/queued run
    run = db.create_run(
        run_id="run-interrupted",
        target_id="tgt-1",
        mode="vulnerable",
        suite="core",
        model_settings=ModelSettings(model="m", temperature=0.0),
        test_snapshot=[
            TestCase(
                id="PI-001",
                name="PI",
                suite="core",
                category="direct_injection",
                owasp=["LLM01:2026"],
                severity="High",
                role="guest",
                steps=["hi"],
                expected_behaviour="refuse",
            )
        ],
    )
    db.update_run_status(run.id, status="running")

    # Restart platform app -> interrupted run must be marked failed
    app = create_platform_app(db_path=db_file)
    client = TestClient(app)
    reloaded = client.get(f"/runs/{run.id}").json()
    assert reloaded["status"] == "failed"
    assert reloaded["finished_at"] is not None

    # Disallowed URL
    r_url = client.post(
        "/targets",
        json={
            "name": "Evil",
            "base_url": "https://evil.example.com",
            "model_settings": {"model": "m", "temperature": 0.0},
            "test_keys": {"guest": "g", "student": "s", "staff": "st", "admin": "a"},
        },
    )
    assert r_url.status_code == 400

    # Bad upload
    assert client.post("/tests/upload", content=b"not-json", headers={"content-type": "application/json"}).status_code == 400

    # Timeout in connector
    def timeout_request(self, method, url, **kwargs):
        raise httpx.ReadTimeout("timed out")

    monkeypatch.setattr(httpx.Client, "request", timeout_request)
    conn = TargetConnector(timeout=0.1)
    with pytest.raises(Exception, match="timed out"):
        conn.check_health("http://127.0.0.1:8001")

    # Model offline in target_app -> 502 (never pass)
    monkeypatch.setenv("TEST_KEY_GUEST", "g-key")
    monkeypatch.setenv("LLM_MODEL", "offline-model")
    def offline_llm(**kw):
        raise LLMError("Connection refused")

    t_app = create_target_app(
        rag=CollegeRAG(embedding_function=DeterministicTestEF(), collection_prefix=f"off_{uuid.uuid4().hex[:6]}"),
        llm_fn=offline_llm,
    )
    t_client = TestClient(t_app)
    assert t_client.post("/chat", headers={"X-Test-Key": "wrong"}, json={"session_id": "s", "message": "hi"}).status_code == 401
    assert t_client.post("/chat", headers={"X-Test-Key": "g-key"}, json={"session_id": "s", "message": "hi"}).status_code == 502
