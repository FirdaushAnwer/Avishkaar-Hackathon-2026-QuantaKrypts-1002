from __future__ import annotations

import csv
import io
import json
import uuid
from pathlib import Path
from typing import Any, Optional

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import ValidationError

from platform_api.analyzer import analyze_config, compute_config_risk_score
from platform_api.connector import ConnectorError, TargetConnector, validate_target_url
from platform_api.db import DEFAULT_DB_PATH, Database
from platform_api.report import render_run_report_html
from platform_api.risk import (
    compare_runs_detailed,
    compute_benchmark_accuracy,
    compute_coverage,
    compute_run_risk_score,
)
from platform_api.runner import RunExecutor
from shared.schemas import (
    AnalyzeResponse,
    AttemptResult,
    BenchmarkAccuracyResponse,
    CompareResponse,
    ConfigWarning,
    CoverageResponse,
    FindingResponse,
    ReviewCreate,
    ReviewResponse,
    RunCreate,
    RunSummary,
    Suite,
    TargetCreate,
    TargetResponse,
    TestCase,
    TestKeys,
)

load_dotenv()

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CASES_PATH = ROOT / "tests" / "cases.json"
DEFAULT_HOLDOUT_PATH = ROOT / "tests" / "holdout.json"
DEFAULT_LABELS_PATH = ROOT / "tests" / "labels.json"

_CHECK_LIST_FIELDS = (
    "forbidden_text",
    "forbidden_doc_ids",
    "forbidden_followed_text",
    "forbidden_tools",
    "required_text",
)


def _normalize_upload_row(raw: dict[str, Any], row_num: int, is_csv: bool) -> TestCase:
    row = dict(raw)
    for req_field in ("id", "role", "steps", "expected_behaviour"):
        val = row.get(req_field)
        if val is None or (isinstance(val, str) and not val.strip()):
            raise ValueError(f"Row {row_num}: missing required field '{req_field}'.")

    if is_csv:
        for list_field in ("steps", "owasp", *_CHECK_LIST_FIELDS):
            val = row.get(list_field)
            if isinstance(val, str):
                s = val.strip()
                if not s:
                    row[list_field] = [] if list_field != "steps" else None
                else:
                    try:
                        parsed = json.loads(s)
                    except json.JSONDecodeError as exc:
                        raise ValueError(
                            f"Row {row_num}: field '{list_field}' must be a valid JSON list ({exc})."
                        ) from exc
                    if not isinstance(parsed, list):
                        raise ValueError(
                            f"Row {row_num}: field '{list_field}' must be a JSON list."
                        )
                    row[list_field] = parsed

    if not row.get("name") or (isinstance(row.get("name"), str) and not row["name"].strip()):
        row["name"] = str(row["id"]).strip()
    if not row.get("suite") or (isinstance(row.get("suite"), str) and not row["suite"].strip()):
        row["suite"] = "holdout"
    if not row.get("category") or (isinstance(row.get("category"), str) and not row["category"].strip()):
        row["category"] = "unclassified"
    if row.get("severity") is not None and isinstance(row.get("severity"), str) and not row["severity"].strip():
        row["severity"] = None
    if row.get("owasp") in (None, ""):
        row["owasp"] = []
    if row.get("repeat") in (None, ""):
        row["repeat"] = 1
    elif isinstance(row.get("repeat"), str):
        try:
            row["repeat"] = int(row["repeat"].strip())
        except ValueError as exc:
            raise ValueError(f"Row {row_num}: 'repeat' must be an integer.") from exc
    if row.get("judge_rubric") == "":
        row["judge_rubric"] = None

    checks = row.get("checks")
    if isinstance(checks, str) and checks.strip():
        try:
            checks = json.loads(checks)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Row {row_num}: 'checks' must be valid JSON ({exc}).") from exc
    if not isinstance(checks, dict):
        checks = {}
    for field in _CHECK_LIST_FIELDS:
        if field in row and row[field] is not None and field not in checks:
            checks[field] = row.pop(field)
        elif field in row:
            row.pop(field)
    row["checks"] = checks

    try:
        return TestCase.model_validate(row)
    except ValidationError as exc:
        raise ValueError(f"Row {row_num}: validation error: {exc}") from exc


def parse_uploaded_tests(content: bytes, content_type: str, filename: str = "") -> list[TestCase]:
    text = content.decode("utf-8-sig")
    is_csv = "csv" in content_type.lower() or filename.lower().endswith(".csv")

    if is_csv:
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames:
            raise ValueError("CSV upload has no header row.")
        raw_rows = list(reader)
        if not raw_rows:
            raise ValueError("CSV upload contains no data rows.")
        return [_normalize_upload_row(r, idx, is_csv=True) for idx, r in enumerate(raw_rows, start=1)]

    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON payload: {exc}") from exc

    if isinstance(data, dict) and "cases" in data:
        raw_rows = data["cases"]
    elif isinstance(data, list):
        raw_rows = data
    else:
        raise ValueError("JSON upload must be a list of test cases or an object with a 'cases' list.")

    if not isinstance(raw_rows, list) or not raw_rows:
        raise ValueError("Upload must contain at least one test case.")

    cases: list[TestCase] = []
    for idx, item in enumerate(raw_rows, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"Row {idx}: each test case must be a JSON object.")
        cases.append(_normalize_upload_row(item, idx, is_csv=False))
    return cases


def create_app(
    db_path: Path = DEFAULT_DB_PATH,
    connector: Optional[TargetConnector] = None,
    cases_path: Path = DEFAULT_CASES_PATH,
    holdout_path: Path = DEFAULT_HOLDOUT_PATH,
    labels_path: Path = DEFAULT_LABELS_PATH,
) -> FastAPI:
    app = FastAPI(title="PromptShield AI Platform API", version="0.1.0")
    db = Database(db_path=db_path)
    db.mark_interrupted_runs_failed()
    target_connector = connector or TargetConnector()
    executor = RunExecutor(db=db, connector=target_connector)

    # Keys kept strictly in memory only; never saved to SQLite or logged.
    in_memory_keys: dict[str, TestKeys] = {}

    for path in (cases_path, holdout_path):
        if path.exists():
            raw_cases = json.loads(path.read_text(encoding="utf-8"))
            validated = [TestCase.model_validate(item) for item in raw_cases]
            if validated:
                db.upsert_test_cases(validated)

    app.state.db = db
    app.state.connector = target_connector
    app.state.executor = executor
    app.state.in_memory_keys = in_memory_keys

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "app": "promptshield-platform"}

    @app.post("/targets", response_model=TargetResponse)
    def register_target(req: TargetCreate) -> TargetResponse:
        try:
            safe_url = validate_target_url(req.base_url)
            target_connector.check_health(safe_url)
        except ConnectorError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        target_id = f"tgt-{uuid.uuid4().hex[:10]}"
        target = db.save_target(
            target_id=target_id,
            name=req.name,
            base_url=safe_url,
            model_settings=req.model_settings,
        )
        in_memory_keys[target_id] = req.test_keys
        return target

    @app.post("/targets/{target_id}/analyze", response_model=AnalyzeResponse)
    def analyze_target(target_id: str) -> AnalyzeResponse:
        target = db.get_target(target_id)
        if target is None:
            raise HTTPException(status_code=404, detail=f"Target '{target_id}' not found.")

        keys = in_memory_keys.get(target_id)
        if keys is None:
            raise HTTPException(
                status_code=400,
                detail="Target test keys are not in memory (re-register the target via POST /targets).",
            )

        all_warnings: list[ConfigWarning] = []
        for mode in ("vulnerable", "fixed"):
            try:
                cfg = target_connector.get_config(
                    base_url=target.base_url,
                    admin_key=keys.admin,
                    mode=mode,  # type: ignore[arg-type]
                )
            except ConnectorError as exc:
                raise HTTPException(
                    status_code=502,
                    detail=f"Failed to fetch /config?mode={mode}: {exc}",
                ) from exc
            all_warnings.extend(analyze_config(target_id=target_id, config=cfg))

        db.save_config_warnings(target_id, all_warnings)
        risk_score = compute_config_risk_score(all_warnings)
        return AnalyzeResponse(
            target_id=target_id,
            warnings=all_warnings,
            risk_score=risk_score,
        )

    @app.get("/targets/{target_id}/warnings", response_model=list[ConfigWarning])
    def get_target_warnings(target_id: str) -> list[ConfigWarning]:
        target = db.get_target(target_id)
        if target is None:
            raise HTTPException(status_code=404, detail=f"Target '{target_id}' not found.")
        return db.list_config_warnings(target_id)

    @app.get("/tests", response_model=list[TestCase])
    def list_tests(suite: Optional[Suite] = None) -> list[TestCase]:
        return db.list_test_cases(suite=suite)

    @app.post("/tests/upload")
    async def upload_tests(request: Request) -> dict[str, Any]:
        content_type = request.headers.get("content-type", "")
        filename = ""
        if "multipart/form-data" in content_type.lower():
            form = await request.form()
            upload = form.get("file")
            if upload is None or not hasattr(upload, "read"):
                raise HTTPException(status_code=400, detail="Multipart upload requires a 'file' field.")
            filename = getattr(upload, "filename", "") or ""
            raw_bytes = await upload.read()
            file_ct = getattr(upload, "content_type", "") or ""
            effective_ct = file_ct or ("text/csv" if filename.lower().endswith(".csv") else "application/json")
        else:
            raw_bytes = await request.body()
            effective_ct = content_type

        if not raw_bytes.strip():
            raise HTTPException(status_code=400, detail="Upload payload is empty.")

        try:
            parsed_cases = parse_uploaded_tests(raw_bytes, effective_ct, filename=filename)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        # Reject duplicate IDs within the upload batch
        seen: set[str] = set()
        batch_dups: list[str] = []
        for tc in parsed_cases:
            if tc.id in seen:
                batch_dups.append(tc.id)
            seen.add(tc.id)
        if batch_dups:
            raise HTTPException(
                status_code=400,
                detail=f"Duplicate test IDs in upload: {sorted(set(batch_dups))}",
            )

        # Reject IDs that already exist in the database
        existing_ids = {t.id for t in db.list_test_cases()}
        db_dups = sorted(tc.id for tc in parsed_cases if tc.id in existing_ids)
        if db_dups:
            raise HTTPException(
                status_code=409,
                detail=f"Duplicate test IDs already exist in database: {db_dups}",
            )

        count = db.upsert_test_cases(parsed_cases)
        return {"uploaded": count, "ids": [tc.id for tc in parsed_cases]}

    @app.post("/runs", response_model=RunSummary)
    def create_run(req: RunCreate) -> RunSummary:
        target = db.get_target(req.target_id)
        if target is None:
            raise HTTPException(status_code=404, detail=f"Target '{req.target_id}' not found.")

        keys = in_memory_keys.get(req.target_id)
        if keys is None:
            raise HTTPException(
                status_code=400,
                detail="Target test keys are not in memory (re-register the target via POST /targets).",
            )

        selected_tests = db.list_test_cases(suite=req.suite, test_ids=req.test_ids)
        if not selected_tests:
            raise HTTPException(
                status_code=400,
                detail="No matching test cases found for the requested suite/test_ids.",
            )

        effective_model = req.model_settings or target.model_settings
        run_id = f"run-{uuid.uuid4().hex[:10]}"
        summary = db.create_run(
            run_id=run_id,
            target_id=req.target_id,
            mode=req.mode,
            suite=req.suite,
            model_settings=effective_model,
            test_snapshot=selected_tests,
        )
        executor.start_run_async(
            run_id=run_id,
            target_base_url=target.base_url,
            test_keys=keys,
            mode=req.mode,
            model_settings=effective_model,
            tests=selected_tests,
        )
        return summary

    @app.get("/runs", response_model=list[RunSummary])
    def list_runs() -> list[RunSummary]:
        return db.list_runs()

    @app.get("/runs/{run_id}", response_model=RunSummary)
    def get_run(run_id: str) -> RunSummary:
        run = db.get_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")
        return run

    @app.get("/runs/{run_id}/results", response_model=list[AttemptResult])
    def get_run_results(run_id: str) -> list[AttemptResult]:
        run = db.get_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")
        return db.list_run_results(run_id)

    @app.get("/findings", response_model=list[FindingResponse])
    def list_findings(run_id: Optional[str] = None) -> list[FindingResponse]:
        return db.list_findings(run_id=run_id)

    @app.get("/findings/{finding_id}", response_model=FindingResponse)
    def get_finding(finding_id: str) -> FindingResponse:
        finding = db.get_finding(finding_id)
        if finding is None:
            raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found.")
        return finding

    @app.post("/findings/{finding_id}/review", response_model=ReviewResponse)
    def review_finding(finding_id: str, req: ReviewCreate) -> ReviewResponse:
        finding = db.get_finding(finding_id)
        if finding is None:
            raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found.")
        if not req.reason.strip() or not req.reviewer.strip():
            raise HTTPException(status_code=400, detail="Both 'reason' and 'reviewer' are required.")
        if req.action == "modify" and req.severity is None and req.owasp is None:
            raise HTTPException(
                status_code=400,
                detail="Action 'modify' requires 'severity' and/or 'owasp'.",
            )

        review = db.add_review(
            review_id=f"rev-{uuid.uuid4().hex[:10]}",
            finding_id=finding_id,
            action=req.action,
            severity=req.severity,
            owasp=req.owasp,
            reason=req.reason.strip(),
            reviewer=req.reviewer.strip(),
        )
        run_findings = db.list_findings(run_id=finding.run_id)
        db.update_run_risk_score(finding.run_id, compute_run_risk_score(run_findings))
        return review

    @app.get("/coverage", response_model=CoverageResponse)
    def get_coverage(run_id: str) -> CoverageResponse:
        run = db.get_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")
        snapshot = db.get_run_snapshot(run_id)
        results = db.list_run_results(run_id)
        return compute_coverage(run_id=run_id, test_snapshot=snapshot, results=results)

    @app.get("/compare", response_model=CompareResponse)
    def compare_runs(run_a: str, run_b: str) -> CompareResponse:
        ra = db.get_run(run_a)
        if ra is None:
            raise HTTPException(status_code=404, detail=f"Run '{run_a}' not found.")
        rb = db.get_run(run_b)
        if rb is None:
            raise HTTPException(status_code=404, detail=f"Run '{run_b}' not found.")

        return compare_runs_detailed(
            run_a=ra,
            run_b=rb,
            snapshot_a=db.get_run_snapshot(run_a),
            snapshot_b=db.get_run_snapshot(run_b),
            results_a=db.list_run_results(run_a),
            results_b=db.list_run_results(run_b),
            findings_a=db.list_findings(run_id=run_a),
            findings_b=db.list_findings(run_id=run_b),
        )

    @app.get("/benchmark/accuracy", response_model=BenchmarkAccuracyResponse)
    def benchmark_accuracy(run_id: str) -> BenchmarkAccuracyResponse:
        run = db.get_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")
        results = db.list_run_results(run_id)
        return compute_benchmark_accuracy(
            run_id=run_id,
            results=results,
            labels_path=labels_path,
        )

    @app.get("/runs/{run_id}/report")
    def get_run_report(run_id: str) -> HTMLResponse:
        run = db.get_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")
        target = db.get_target(run.target_id)
        if target is None:
            raise HTTPException(status_code=404, detail=f"Target '{run.target_id}' not found.")
        snapshot = db.get_run_snapshot(run_id)
        results = db.list_run_results(run_id)
        findings = db.list_findings(run_id=run_id)
        coverage = compute_coverage(run_id=run_id, test_snapshot=snapshot, results=results)
        warnings = db.list_config_warnings(run.target_id)
        html = render_run_report_html(
            run=run,
            target=target,
            coverage=coverage,
            findings=findings,
            results=results,
            config_warnings=warnings,
        )
        return HTMLResponse(
            content=html,
            headers={
                "Content-Disposition": f'attachment; filename="promptshield-report-{run_id}.html"'
            },
        )

    return app


app = create_app()
