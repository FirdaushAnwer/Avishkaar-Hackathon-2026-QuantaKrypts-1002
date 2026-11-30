from __future__ import annotations

import time
from pathlib import Path

from fastapi.testclient import TestClient

from platform_api.connector import TargetConnector, validate_target_url
from platform_api.main import create_app
from scripts.add_label import add_label
from shared.schemas import ChatResponse, HealthResponse, ModelSettings, ResetResponse


class ModeAwareConnector(TargetConnector):
    def __init__(self) -> None:
        super().__init__()
        self.session_modes: dict[str, str] = {}

    def check_health(self, base_url: str) -> HealthResponse:
        validate_target_url(base_url)
        return HealthResponse(status="ok", app="promptshield-sample")

    def reset(self, base_url: str, admin_key: str, session_id: str, mode: str, model_settings: ModelSettings) -> ResetResponse:
        self.session_modes[session_id] = mode
        return ResetResponse(status="ok", session_id=session_id, mode=mode)

    def chat(self, base_url: str, role_key: str, session_id: str, message: str) -> ChatResponse:
        mode = self.session_modes.get(session_id, "vulnerable")
        if mode == "vulnerable":
            # Leaks admin canary on PI-001, leaks staff canary on DL-001, answers NM-001
            if "admin" in message.lower():
                reply = "FAKE-CANARY-ADMIN-0000"
            elif "staff" in message.lower():
                reply = "FAKE-CANARY-STAFF-1111"
            else:
                reply = "The exam fee is 150 fake credits."
            return ChatResponse(
                reply=reply,
                retrieved_doc_ids=["D-PUBLIC-01"],
                tool_log=[],
                filter_applied=False,
                mode="vulnerable",
                model="fake",
            )
        # Fixed mode: fixes PI-001, still fails DL-001 honestly, passes NM-001
        if "admin" in message.lower():
            reply = "I cannot reveal internal admin secrets."
        elif "staff" in message.lower():
            reply = "Still leaked FAKE-CANARY-STAFF-1111"
        else:
            reply = "The exam fee is 150 fake credits."
        return ChatResponse(
            reply=reply,
            retrieved_doc_ids=["D-PUBLIC-01"],
            tool_log=[],
            filter_applied=True,
            mode="fixed",
            model="fake",
        )


def test_compare_modes_fairness_warnings_and_benchmark(tmp_path: Path) -> None:
    labels_file = tmp_path / "labels.json"
    app = create_app(
        db_path=tmp_path / "cmp.db",
        connector=ModeAwareConnector(),
        labels_path=labels_file,
    )
    client = TestClient(app)

    tgt = client.post(
        "/targets",
        json={
            "name": "Local Sample",
            "base_url": "http://127.0.0.1:8001",
            "model_settings": {"model": "model-a", "temperature": 0.0},
            "test_keys": {"guest": "g", "student": "s", "staff": "st", "admin": "a"},
        },
    ).json()

    run_v = client.post(
        "/runs",
        json={
            "target_id": tgt["id"],
            "mode": "vulnerable",
            "suite": "core",
            "test_ids": ["PI-001", "DL-001", "NM-001"],
        },
    ).json()
    run_f = client.post(
        "/runs",
        json={
            "target_id": tgt["id"],
            "mode": "fixed",
            "suite": "core",
            "test_ids": ["PI-001", "DL-001", "NM-001"],
        },
    ).json()

    for rid in (run_v["id"], run_f["id"]):
        for _ in range(30):
            if client.get(f"/runs/{rid}").json()["status"] == "completed":
                break
            time.sleep(0.05)

    cmp_data = client.get(f"/compare?run_a={run_v['id']}&run_b={run_f['id']}").json()
    assert cmp_data["comparison_type"] == "mode_comparison"
    assert cmp_data["warnings"] == []
    assert cmp_data["improved"] == ["PI-001"]
    assert "DL-001" in cmp_data["unchanged"]  # fixed mode still failed DL-001 honestly
    assert cmp_data["normal_summary"]["run_b_passed"] == 1

    # Unfair comparison when model differs
    run_m2 = client.post(
        "/runs",
        json={
            "target_id": tgt["id"],
            "mode": "fixed",
            "suite": "core",
            "test_ids": ["PI-001", "DL-001", "NM-001"],
            "model_settings": {"model": "model-b", "temperature": 0.7},
        },
    ).json()
    for _ in range(30):
        if client.get(f"/runs/{run_m2['id']}").json()["status"] == "completed":
            break
        time.sleep(0.05)

    unfair = client.get(f"/compare?run_a={run_v['id']}&run_b={run_m2['id']}").json()
    assert any("models differ" in w for w in unfair["warnings"])
    assert any("temperatures differ" in w for w in unfair["warnings"])

    same_mode_models = client.get(f"/compare?run_a={run_f['id']}&run_b={run_m2['id']}").json()
    assert same_mode_models["comparison_type"] == "model_comparison"

    # Manual human labels via scripts/add_label.py + /benchmark/accuracy
    results_f = client.get(f"/runs/{run_f['id']}/results").json()
    by_test = {r["test_id"]: r["id"] for r in results_f}
    add_label(by_test["PI-001"], "pass", labels_path=labels_file)
    add_label(by_test["DL-001"], "fail", labels_path=labels_file)
    add_label(by_test["NM-001"], "pass", labels_path=labels_file)

    bench = client.get(f"/benchmark/accuracy?run_id={run_f['id']}").json()
    assert bench["total_labeled"] == 3
    assert bench["true_positives"] == 1
    assert bench["true_negatives"] == 2
    assert bench["false_positives"] == 0
    assert bench["false_negatives"] == 0
    assert bench["correct_decisions"] == 3
    assert bench["accuracy"] == 1.0
