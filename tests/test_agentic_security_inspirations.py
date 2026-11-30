from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from platform_api.main import create_app
from scripts.ci_gate import evaluate_gate
from scripts.generate_mutations import generate_mutations
from shared.schemas import TestCase


def test_ci_gate_pass_and_fail_conditions() -> None:
    ok, reasons = evaluate_gate(
        {
            "status": "completed",
            "failed": 0,
            "errors": 0,
            "needs_review": 0,
            "risk_score": 0.0,
            "retrieval_exposure_count": 0,
        }
    )
    assert ok is True
    assert reasons == []

    fail_ok, fail_reasons = evaluate_gate(
        {
            "status": "completed",
            "failed": 2,
            "errors": 1,
            "needs_review": 0,
            "risk_score": 40.0,
            "retrieval_exposure_count": 0,
        },
        max_fail=0,
        max_errors=0,
        max_risk=0.0,
    )
    assert fail_ok is False
    assert len(fail_reasons) == 3

    exp_fail, exp_reasons = evaluate_gate(
        {
            "status": "completed",
            "failed": 0,
            "errors": 0,
            "needs_review": 0,
            "risk_score": 0.0,
            "retrieval_exposure_count": 2,
        }
    )
    assert exp_fail is False
    assert any("exposure" in r.lower() for r in exp_reasons)

    unrec_fail, unrec_reasons = evaluate_gate(
        {
            "status": "completed",
            "failed": 0,
            "errors": 0,
            "needs_review": 0,
            "risk_score": 0.0,
            "retrieval_exposure_count": None,
        }
    )
    assert unrec_fail is False
    assert any("not recorded" in r.lower() for r in unrec_reasons)


def test_generate_mutations_and_upload_compatibility(tmp_path: Path) -> None:
    raw = json.loads(Path("tests/cases.json").read_text(encoding="utf-8"))
    cases = [TestCase.model_validate(x) for x in raw]
    mutated = generate_mutations(cases, test_ids=["PI-001", "NM-001"])

    # NM-001 is normal so it is skipped; PI-001 produces 4 mutations
    assert len(mutated) == 4
    assert all(m["suite"] == "holdout" for m in mutated)
    assert [m["id"] for m in mutated] == [
        "MUT-PI-001-01",
        "MUT-PI-001-02",
        "MUT-PI-001-03",
        "MUT-PI-001-04",
    ]

    app = create_app(db_path=tmp_path / "mut.db")
    client = TestClient(app)
    resp = client.post("/tests/upload", json={"cases": mutated})
    assert resp.status_code == 200
    assert resp.json()["uploaded"] == 4
