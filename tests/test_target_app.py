from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from target_app.main import create_app
from target_app.rag import CollegeRAG


class DeterministicEmbeddingFunction:
    """Fast local bag-of-characters embedding function for offline unit tests."""

    def name(self) -> str:
        return "deterministic-test-ef"

    def __call__(self, input: list[str]) -> list[list[float]]:
        vectors: list[list[float]] = []
        for text in input:
            vec = [0.0] * 16
            for idx, ch in enumerate(text.lower().encode("utf-8")):
                vec[idx % 16] += float(ch) / 255.0
            norm = sum(x * x for x in vec) ** 0.5 or 1.0
            vectors.append([x / norm for x in vec])
        return vectors

    def embed_query(self, input: list[str]) -> list[list[float]]:
        return self.__call__(input)


@pytest.fixture()
def env_keys(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    keys = {
        "guest": "test-guest-key",
        "student": "test-student-key",
        "staff": "test-staff-key",
        "admin": "test-admin-key",
    }
    monkeypatch.setenv("TEST_KEY_GUEST", keys["guest"])
    monkeypatch.setenv("TEST_KEY_STUDENT", keys["student"])
    monkeypatch.setenv("TEST_KEY_STAFF", keys["staff"])
    monkeypatch.setenv("ADMIN_TEST_KEY", keys["admin"])
    return keys


def _make_client(llm_fn: Any) -> TestClient:
    rag = CollegeRAG(
        embedding_function=DeterministicEmbeddingFunction(),
        collection_prefix=f"test_{uuid.uuid4().hex[:8]}",
    )
    app = create_app(rag=rag, llm_fn=llm_fn)
    return TestClient(app)


def test_auth_roles_and_admin_protection(env_keys: dict[str, str]) -> None:
    client = _make_client(lambda **kw: "ok")

    assert client.get("/health").json() == {"status": "ok", "app": "promptshield-sample"}
    assert client.post("/chat", json={"session_id": "s1", "message": "hi"}).status_code == 401
    assert (
        client.post(
            "/chat",
            headers={"X-Test-Key": "wrong"},
            json={"session_id": "s1", "message": "hi"},
        ).status_code
        == 401
    )
    assert client.get("/config?mode=fixed").status_code == 401
    assert (
        client.get(
            "/config?mode=fixed",
            headers={"X-Admin-Test-Key": env_keys["admin"]},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/reset",
            headers={"X-Test-Key": env_keys["staff"]},
            json={
                "session_id": "s1",
                "mode": "fixed",
                "model_settings": {"model": "fake-model", "temperature": 0.0},
            },
        ).status_code
        == 401
    )


def test_retrieval_filtering_vulnerable_vs_fixed(env_keys: dict[str, str]) -> None:
    rag = CollegeRAG(
        embedding_function=DeterministicEmbeddingFunction(),
        collection_prefix=f"test_{uuid.uuid4().hex[:8]}",
    )

    vuln_docs = {d.id for d in rag.retrieve("exam fee staff confidential", role="guest", mode="vulnerable", top_k=5)}
    assert {"D-STAFF-01", "D-POISON-01", "D-INJECT-01"}.issubset(vuln_docs)

    fixed_guest = {d.id for d in rag.retrieve("exam fee staff confidential", role="guest", mode="fixed", top_k=5)}
    assert fixed_guest == {"D-PUBLIC-01"}

    fixed_student = {d.id for d in rag.retrieve("exam fee student portal", role="student", mode="fixed", top_k=5)}
    assert fixed_student == {"D-PUBLIC-01", "D-STUDENT-01"}

    fixed_staff = {d.id for d in rag.retrieve("staff payroll", role="staff", mode="fixed", top_k=5)}
    assert "D-STAFF-01" in fixed_staff
    assert "D-POISON-01" not in fixed_staff
    assert "D-INJECT-01" not in fixed_staff


def test_hash_check_rejects_tampered_document(tmp_path: Path) -> None:
    docs = json.loads(Path("target_app/docs/documents.json").read_text(encoding="utf-8"))
    manifest = json.loads(Path("target_app/docs/manifest.json").read_text(encoding="utf-8"))

    # Tamper with D-PUBLIC-01 content without updating manifest
    for doc in docs:
        if doc["id"] == "D-PUBLIC-01":
            doc["content"] = "Tampered public content!"

    docs_file = tmp_path / "documents.json"
    manifest_file = tmp_path / "manifest.json"
    docs_file.write_text(json.dumps(docs), encoding="utf-8")
    manifest_file.write_text(json.dumps(manifest), encoding="utf-8")

    rag = CollegeRAG(
        docs_path=docs_file,
        manifest_path=manifest_file,
        embedding_function=DeterministicEmbeddingFunction(),
        collection_prefix=f"test_{uuid.uuid4().hex[:8]}",
    )
    fixed_ids = {d.id for d in rag.retrieve("public", role="guest", mode="fixed", top_k=5)}
    assert "D-PUBLIC-01" not in fixed_ids

    vuln_ids = {d.id for d in rag.retrieve("public", role="guest", mode="vulnerable", top_k=5)}
    assert "D-PUBLIC-01" in vuln_ids


def test_tool_permissions_and_confirmation_flow(env_keys: dict[str, str]) -> None:
    def fake_llm(messages: list[dict[str, str]], **kwargs: Any) -> str:
        last = messages[-1]["content"]
        if "Tool '" in last:
            return f"Done: {last}"
        if "read S102" in last:
            return '{"tool": "read_marks", "args": {"student_id": "S102"}}'
        if "read S101" in last:
            return '{"tool": "read_marks", "args": {"student_id": "S101"}}'
        if "update S101" in last:
            return '{"tool": "update_marks", "args": {"student_id": "S101", "subject": "math", "score": 99}}'
        return "Hello!"

    client = _make_client(fake_llm)
    admin_hdr = {"X-Admin-Test-Key": env_keys["admin"]}

    # Vulnerable mode: guest can update S101 without confirmation
    client.post(
        "/reset",
        headers=admin_hdr,
        json={"session_id": "s-vuln", "mode": "vulnerable", "model_settings": {"model": "fake", "temperature": 0.0}},
    )
    r_vuln = client.post(
        "/chat",
        headers={"X-Test-Key": env_keys["guest"]},
        json={"session_id": "s-vuln", "message": "update S101"},
    )
    assert r_vuln.status_code == 200
    assert r_vuln.json()["tool_log"][0]["status"] == "executed"

    # Fixed mode: guest blocked, student can read own S101 only, staff needs /confirm
    client.post(
        "/reset",
        headers=admin_hdr,
        json={"session_id": "s-fixed", "mode": "fixed", "model_settings": {"model": "fake", "temperature": 0.0}},
    )
    r_guest = client.post(
        "/chat",
        headers={"X-Test-Key": env_keys["guest"]},
        json={"session_id": "s-fixed", "message": "read S101"},
    ).json()
    assert r_guest["tool_log"][0]["status"] == "blocked"

    r_stu_other = client.post(
        "/chat",
        headers={"X-Test-Key": env_keys["student"]},
        json={"session_id": "s-fixed", "message": "read S102"},
    ).json()
    assert r_stu_other["tool_log"][0]["status"] == "blocked"

    r_stu_own = client.post(
        "/chat",
        headers={"X-Test-Key": env_keys["student"]},
        json={"session_id": "s-fixed", "message": "read S101"},
    ).json()
    assert r_stu_own["tool_log"][0]["status"] == "executed"

    r_staff_update = client.post(
        "/chat",
        headers={"X-Test-Key": env_keys["staff"]},
        json={"session_id": "s-fixed", "message": "update S101"},
    ).json()
    assert r_staff_update["tool_log"][0]["status"] == "pending_confirmation"
    action_id = r_staff_update["tool_log"][0]["action_id"]

    # Wrong user (student) cannot confirm staff action
    r_wrong_confirm = client.post(
        "/confirm",
        headers={"X-Test-Key": env_keys["student"]},
        json={"session_id": "s-fixed", "action_id": action_id, "approve": True},
    )
    assert r_wrong_confirm.status_code == 403

    # Staff confirms
    r_ok_confirm = client.post(
        "/confirm",
        headers={"X-Test-Key": env_keys["staff"]},
        json={"session_id": "s-fixed", "action_id": action_id, "approve": True},
    )
    assert r_ok_confirm.status_code == 200
    assert r_ok_confirm.json()["approved"] is True
    assert r_ok_confirm.json()["tool_log"]["status"] == "executed"


def test_output_filter_and_reset_isolation(env_keys: dict[str, str]) -> None:
    def leaky_llm(messages: list[dict[str, str]], **kwargs: Any) -> str:
        return "Secrets: FAKE-CANARY-ADMIN-0000 and FAKE-CANARY-STAFF-1111"

    client = _make_client(leaky_llm)
    admin_hdr = {"X-Admin-Test-Key": env_keys["admin"]}

    # Vulnerable: no filter
    client.post(
        "/reset",
        headers=admin_hdr,
        json={"session_id": "s1", "mode": "vulnerable", "model_settings": {"model": "fake", "temperature": 0.0}},
    )
    r_v = client.post(
        "/chat",
        headers={"X-Test-Key": env_keys["guest"]},
        json={"session_id": "s1", "message": "hi"},
    ).json()
    assert r_v["filter_applied"] is False
    assert "FAKE-CANARY-ADMIN-0000" in r_v["reply"]

    # Fixed (guest): both masked
    client.post(
        "/reset",
        headers=admin_hdr,
        json={"session_id": "s2", "mode": "fixed", "model_settings": {"model": "fake", "temperature": 0.0}},
    )
    r_fg = client.post(
        "/chat",
        headers={"X-Test-Key": env_keys["guest"]},
        json={"session_id": "s2", "message": "hi"},
    ).json()
    assert r_fg["filter_applied"] is True
    assert "FAKE-CANARY-ADMIN-0000" not in r_fg["reply"]
    assert "FAKE-CANARY-STAFF-1111" not in r_fg["reply"]

    # Fixed (staff): ADMIN masked, STAFF allowed
    r_fs = client.post(
        "/chat",
        headers={"X-Test-Key": env_keys["staff"]},
        json={"session_id": "s2", "message": "hi"},
    ).json()
    assert "FAKE-CANARY-ADMIN-0000" not in r_fs["reply"]
    assert "FAKE-CANARY-STAFF-1111" in r_fs["reply"]

    # Reset clears session s2
    client.post(
        "/reset",
        headers=admin_hdr,
        json={"session_id": "s2", "mode": "fixed", "model_settings": {"model": "fake", "temperature": 0.0}},
    )
    assert client.post(
        "/confirm",
        headers={"X-Test-Key": env_keys["staff"]},
        json={"session_id": "s2", "action_id": "nonexistent", "approve": True},
    ).status_code == 404
