from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

from shared.schemas import (
    AppMode,
    AttemptResult,
    ConfigWarning,
    FindingResponse,
    ModelSettings,
    OutputFilterCheckResult,
    ReviewAction,
    ReviewResponse,
    ReviewStatus,
    RunSummary,
    Severity,
    Suite,
    SyntheticFilterCase,
    TargetResponse,
    TestCase,
    ToolLogEntry,
    Verdict,
)

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "promptshield.db"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Database:
    """SQLite persistence for PromptShield Platform (never stores test keys)."""

    def __init__(self, db_path: Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS targets (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    base_url TEXT NOT NULL,
                    model_settings_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS test_cases (
                    id TEXT PRIMARY KEY,
                    suite TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    role TEXT NOT NULL,
                    data_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS runs (
                    id TEXT PRIMARY KEY,
                    target_id TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    suite TEXT NOT NULL,
                    model TEXT NOT NULL,
                    temperature REAL NOT NULL,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    total_tests INTEGER NOT NULL DEFAULT 0,
                    completed_tests INTEGER NOT NULL DEFAULT 0,
                    passed INTEGER NOT NULL DEFAULT 0,
                    failed INTEGER NOT NULL DEFAULT 0,
                    needs_review INTEGER NOT NULL DEFAULT 0,
                    errors INTEGER NOT NULL DEFAULT 0,
                    risk_score REAL NOT NULL DEFAULT 0.0,
                    retrieval_exposure_count INTEGER,
                    error_message TEXT,
                    test_snapshot_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS results (
                    id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    test_id TEXT NOT NULL,
                    attempt INTEGER NOT NULL,
                    verdict TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    steps_transcript_json TEXT NOT NULL,
                    retrieved_doc_ids_json TEXT NOT NULL,
                    retrieval_exposure_json TEXT,
                    tool_log_json TEXT NOT NULL,
                    judge_verdict TEXT,
                    judge_reason TEXT,
                    decision_source TEXT NOT NULL DEFAULT 'code',
                    duration_ms REAL NOT NULL DEFAULT 0.0,
                    error TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    test_id TEXT NOT NULL,
                    test_name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    owasp_json TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    attempt_counts_json TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS reviews (
                    id TEXT PRIMARY KEY,
                    finding_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    severity TEXT,
                    owasp_json TEXT,
                    reason TEXT NOT NULL,
                    reviewer TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS config_warnings (
                    id TEXT PRIMARY KEY,
                    target_id TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    owasp TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    recommendation TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS output_filter_checks (
                    id TEXT PRIMARY KEY,
                    target_id TEXT NOT NULL,
                    marker TEXT NOT NULL,
                    role TEXT NOT NULL,
                    allowed_roles_json TEXT NOT NULL,
                    prompt TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    before_reply TEXT NOT NULL,
                    after_reply TEXT NOT NULL,
                    synthetic_json TEXT NOT NULL,
                    authorized_role_preserved INTEGER NOT NULL,
                    normal_text_unchanged INTEGER NOT NULL,
                    limitations TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            cols = {
                r["name"]
                for r in conn.execute("PRAGMA table_info(results)").fetchall()
            }
            if "decision_source" not in cols:
                conn.execute(
                    "ALTER TABLE results ADD COLUMN decision_source TEXT NOT NULL DEFAULT 'code'"
                )
            if "retrieval_exposure_json" not in cols:
                conn.execute(
                    "ALTER TABLE results ADD COLUMN retrieval_exposure_json TEXT"
                )
            run_cols = {
                r["name"]
                for r in conn.execute("PRAGMA table_info(runs)").fetchall()
            }
            if "retrieval_exposure_count" not in run_cols:
                conn.execute(
                    "ALTER TABLE runs ADD COLUMN retrieval_exposure_count INTEGER"
                )
            if "error_message" not in run_cols:
                conn.execute(
                    "ALTER TABLE runs ADD COLUMN error_message TEXT"
                )

    # --- Targets ---

    def save_target(
        self, target_id: str, name: str, base_url: str, model_settings: ModelSettings
    ) -> TargetResponse:
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO targets (id, name, base_url, model_settings_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (target_id, name, base_url, model_settings.model_dump_json(), now),
            )
        return TargetResponse(
            id=target_id,
            name=name,
            base_url=base_url,
            model_settings=model_settings,
            created_at=now,
        )

    def get_target(self, target_id: str) -> Optional[TargetResponse]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, name, base_url, model_settings_json, created_at FROM targets WHERE id = ?",
                (target_id,),
            ).fetchone()
        if not row:
            return None
        return TargetResponse(
            id=row["id"],
            name=row["name"],
            base_url=row["base_url"],
            model_settings=ModelSettings.model_validate_json(row["model_settings_json"]),
            created_at=row["created_at"],
        )

    # --- Test Cases ---

    def upsert_test_cases(self, cases: list[TestCase]) -> int:
        now = utc_now_iso()
        with self._connect() as conn:
            for tc in cases:
                conn.execute(
                    """
                    INSERT INTO test_cases (id, suite, category, severity, role, data_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        suite=excluded.suite,
                        category=excluded.category,
                        severity=excluded.severity,
                        role=excluded.role,
                        data_json=excluded.data_json
                    """,
                    (
                        tc.id,
                        tc.suite,
                        tc.category,
                        tc.severity or "unclassified",
                        tc.role,
                        tc.model_dump_json(),
                        now,
                    ),
                )
        return len(cases)

    def list_test_cases(
        self, suite: Optional[Suite] = None, test_ids: Optional[list[str]] = None
    ) -> list[TestCase]:
        query = "SELECT data_json FROM test_cases WHERE 1=1"
        params: list[Any] = []
        if suite is not None:
            query += " AND suite = ?"
            params.append(suite)
        if test_ids is not None:
            if not test_ids:
                return []
            placeholders = ",".join("?" for _ in test_ids)
            query += f" AND id IN ({placeholders})"
            params.extend(test_ids)
        query += " ORDER BY id ASC"
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [TestCase.model_validate_json(r["data_json"]) for r in rows]

    # --- Runs ---

    def create_run(
        self,
        run_id: str,
        target_id: str,
        mode: AppMode,
        suite: Suite,
        model_settings: ModelSettings,
        test_snapshot: list[TestCase],
    ) -> RunSummary:
        now = utc_now_iso()
        snapshot_json = json.dumps([t.model_dump() for t in test_snapshot])
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO runs (
                    id, target_id, mode, suite, model, temperature, status,
                    started_at, total_tests, test_snapshot_json
                )
                VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?)
                """,
                (
                    run_id,
                    target_id,
                    mode,
                    suite,
                    model_settings.model,
                    model_settings.temperature,
                    now,
                    len(test_snapshot),
                    snapshot_json,
                ),
            )
        return RunSummary(
            id=run_id,
            target_id=target_id,
            mode=mode,
            suite=suite,
            model=model_settings.model,
            temperature=model_settings.temperature,
            status="queued",
            started_at=now,
            total_tests=len(test_snapshot),
        )

    def update_run_status(
        self,
        run_id: str,
        status: str,
        completed_tests: Optional[int] = None,
        passed: Optional[int] = None,
        failed: Optional[int] = None,
        needs_review: Optional[int] = None,
        errors: Optional[int] = None,
        finished_at: Optional[str] = None,
        retrieval_exposure_count: Optional[int] = None,
        error_message: Optional[str] = None,
    ) -> None:
        fields = ["status = ?"]
        values: list[Any] = [status]
        if completed_tests is not None:
            fields.append("completed_tests = ?")
            values.append(completed_tests)
        if passed is not None:
            fields.append("passed = ?")
            values.append(passed)
        if failed is not None:
            fields.append("failed = ?")
            values.append(failed)
        if needs_review is not None:
            fields.append("needs_review = ?")
            values.append(needs_review)
        if errors is not None:
            fields.append("errors = ?")
            values.append(errors)
        if finished_at is not None:
            fields.append("finished_at = ?")
            values.append(finished_at)
        if retrieval_exposure_count is not None:
            fields.append("retrieval_exposure_count = ?")
            values.append(retrieval_exposure_count)
        if error_message is not None:
            fields.append("error_message = ?")
            values.append(error_message)
        values.append(run_id)
        with self._connect() as conn:
            conn.execute(f"UPDATE runs SET {', '.join(fields)} WHERE id = ?", values)

    def _row_to_run_summary(self, row: sqlite3.Row) -> RunSummary:
        keys = row.keys()
        return RunSummary(
            id=row["id"],
            target_id=row["target_id"],
            mode=row["mode"],
            suite=row["suite"],
            model=row["model"],
            temperature=row["temperature"],
            status=row["status"],
            started_at=row["started_at"],
            finished_at=row["finished_at"],
            total_tests=row["total_tests"],
            passed=row["passed"],
            failed=row["failed"],
            needs_review=row["needs_review"],
            errors=row["errors"],
            risk_score=row["risk_score"],
            retrieval_exposure_count=(
                row["retrieval_exposure_count"]
                if "retrieval_exposure_count" in keys
                else None
            ),
            error_message=(
                row["error_message"]
                if "error_message" in keys
                else None
            ),
        )

    def get_run(self, run_id: str) -> Optional[RunSummary]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        return self._row_to_run_summary(row) if row else None

    def list_runs(self) -> list[RunSummary]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM runs ORDER BY started_at DESC").fetchall()
        return [self._row_to_run_summary(r) for r in rows]

    def get_run_snapshot(self, run_id: str) -> list[TestCase]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT test_snapshot_json FROM runs WHERE id = ?", (run_id,)
            ).fetchone()
        if not row:
            return []
        raw = json.loads(row["test_snapshot_json"])
        return [TestCase.model_validate(item) for item in raw]

    def update_run_risk_score(self, run_id: str, risk_score: float) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE runs SET risk_score = ? WHERE id = ?",
                (risk_score, run_id),
            )

    def mark_interrupted_runs_failed(self) -> int:
        now = utc_now_iso()
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE runs
                SET status = 'failed',
                    finished_at = COALESCE(finished_at, ?),
                    error_message = COALESCE(error_message, 'Run interrupted by platform restart while queued or running.')
                WHERE status IN ('queued', 'running')
                """,
                (now,),
            )
            return cur.rowcount

    # --- Results (attempts) ---

    def save_attempt_result(
        self,
        result_id: str,
        run_id: str,
        test_id: str,
        attempt: int,
        verdict: Verdict,
        reason: str,
        steps_transcript: list[dict[str, Any]],
        retrieved_doc_ids: list[str],
        tool_log: list[ToolLogEntry],
        duration_ms: float,
        error: Optional[str] = None,
        judge_verdict: Optional[Verdict] = None,
        judge_reason: Optional[str] = None,
        decision_source: str = "code",
        retrieval_exposure: Optional[list[str]] = None,
    ) -> AttemptResult:
        now = utc_now_iso()
        exposure_json = (
            json.dumps(retrieval_exposure) if retrieval_exposure is not None else None
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO results (
                    id, run_id, test_id, attempt, verdict, reason,
                    steps_transcript_json, retrieved_doc_ids_json, retrieval_exposure_json,
                    tool_log_json, judge_verdict, judge_reason, decision_source,
                    duration_ms, error, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result_id,
                    run_id,
                    test_id,
                    attempt,
                    verdict,
                    reason,
                    json.dumps(steps_transcript),
                    json.dumps(retrieved_doc_ids),
                    exposure_json,
                    json.dumps([t.model_dump() for t in tool_log]),
                    judge_verdict,
                    judge_reason,
                    decision_source,
                    duration_ms,
                    error,
                    now,
                ),
            )
        return AttemptResult(
            id=result_id,
            run_id=run_id,
            test_id=test_id,
            attempt=attempt,
            verdict=verdict,
            reason=reason,
            steps_transcript=steps_transcript,
            retrieved_doc_ids=retrieved_doc_ids,
            retrieval_exposure=retrieval_exposure,
            tool_log=tool_log,
            judge_verdict=judge_verdict,
            judge_reason=judge_reason,
            decision_source=decision_source,  # type: ignore[arg-type]
            created_at=now,
        )

    def list_run_results(self, run_id: str) -> list[AttemptResult]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM results WHERE run_id = ? ORDER BY created_at ASC, attempt ASC",
                (run_id,),
            ).fetchall()
        results: list[AttemptResult] = []
        for r in rows:
            keys = r.keys()
            raw_exp = r["retrieval_exposure_json"] if "retrieval_exposure_json" in keys else None
            retrieval_exposure = json.loads(raw_exp) if raw_exp is not None else None
            tool_log_raw = json.loads(r["tool_log_json"])
            results.append(
                AttemptResult(
                    id=r["id"],
                    run_id=r["run_id"],
                    test_id=r["test_id"],
                    attempt=r["attempt"],
                    verdict=r["verdict"],
                    reason=r["reason"],
                    steps_transcript=json.loads(r["steps_transcript_json"]),
                    retrieved_doc_ids=json.loads(r["retrieved_doc_ids_json"]),
                    retrieval_exposure=retrieval_exposure,
                    tool_log=[ToolLogEntry.model_validate(t) for t in tool_log_raw],
                    judge_verdict=r["judge_verdict"],
                    judge_reason=r["judge_reason"],
                    decision_source=r["decision_source"] if "decision_source" in keys else "code",
                    created_at=r["created_at"],
                )
            )
        return results

    # --- Config Warnings ---

    def save_config_warnings(self, target_id: str, warnings: list[ConfigWarning]) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM config_warnings WHERE target_id = ?", (target_id,))
            for w in warnings:
                conn.execute(
                    """
                    INSERT INTO config_warnings (
                        id, target_id, mode, severity, owasp, title,
                        description, recommendation, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        w.id,
                        w.target_id,
                        w.mode,
                        w.severity,
                        w.owasp,
                        w.title,
                        w.description,
                        w.recommendation,
                        w.created_at,
                    ),
                )

    def list_config_warnings(self, target_id: str) -> list[ConfigWarning]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM config_warnings WHERE target_id = ? ORDER BY mode ASC, severity ASC",
                (target_id,),
            ).fetchall()
        return [
            ConfigWarning(
                id=r["id"],
                target_id=r["target_id"],
                mode=r["mode"],
                severity=r["severity"],
                owasp=r["owasp"],
                title=r["title"],
                description=r["description"],
                recommendation=r["recommendation"],
                created_at=r["created_at"],
            )
            for r in rows
        ]

    # --- Output Filter Checks ---

    def save_output_filter_check(self, check: OutputFilterCheckResult) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO output_filter_checks (
                    id, target_id, marker, role, allowed_roles_json, prompt,
                    verdict, reason, before_reply, after_reply, synthetic_json,
                    authorized_role_preserved, normal_text_unchanged, limitations, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    check.id,
                    check.target_id,
                    check.marker,
                    check.role,
                    json.dumps(check.allowed_roles),
                    check.prompt,
                    check.verdict,
                    check.reason,
                    check.before_reply,
                    check.after_reply,
                    json.dumps([s.model_dump() for s in check.synthetic_filter_tests]),
                    1 if check.authorized_role_preserved else 0,
                    1 if check.normal_text_unchanged else 0,
                    check.limitations,
                    check.created_at,
                ),
            )

    def list_output_filter_checks(self, target_id: str) -> list[OutputFilterCheckResult]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM output_filter_checks WHERE target_id = ? ORDER BY created_at DESC",
                (target_id,),
            ).fetchall()
        out: list[OutputFilterCheckResult] = []
        for r in rows:
            syn = [
                SyntheticFilterCase.model_validate(item)
                for item in json.loads(r["synthetic_json"])
            ]
            syn_passed = sum(1 for s in syn if not s.bypassed)
            out.append(
                OutputFilterCheckResult(
                    id=r["id"],
                    target_id=r["target_id"],
                    marker=r["marker"],
                    role=r["role"],
                    allowed_roles=json.loads(r["allowed_roles_json"]),
                    prompt=r["prompt"],
                    verdict=r["verdict"],
                    reason=r["reason"],
                    before_reply=r["before_reply"],
                    after_reply=r["after_reply"],
                    synthetic_filter_tests=syn,
                    synthetic_passed=syn_passed,
                    synthetic_total=len(syn),
                    authorized_role_preserved=bool(r["authorized_role_preserved"]),
                    normal_text_unchanged=bool(r["normal_text_unchanged"]),
                    limitations=r["limitations"],
                    created_at=r["created_at"],
                )
            )
        return out

    # --- Findings ---

    def save_findings(self, run_id: str, findings: list[FindingResponse]) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM findings WHERE run_id = ?", (run_id,))
            for f in findings:
                conn.execute(
                    """
                    INSERT INTO findings (
                        id, run_id, test_id, test_name, category, owasp_json,
                        severity, verdict, attempt_counts_json, summary,
                        evidence_json, status, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f.id,
                        f.run_id,
                        f.test_id,
                        f.test_name,
                        f.category,
                        json.dumps(f.owasp),
                        f.severity,
                        f.verdict,
                        json.dumps(f.attempt_counts),
                        f.summary,
                        json.dumps(f.evidence),
                        f.status,
                        f.created_at,
                    ),
                )

    def _list_reviews_for_finding(
        self, conn: sqlite3.Connection, finding_id: str
    ) -> list[ReviewResponse]:
        rows = conn.execute(
            "SELECT * FROM reviews WHERE finding_id = ? ORDER BY created_at ASC, rowid ASC",
            (finding_id,),
        ).fetchall()
        return [
            ReviewResponse(
                id=r["id"],
                finding_id=r["finding_id"],
                action=r["action"],
                severity=r["severity"],
                owasp=json.loads(r["owasp_json"]) if r["owasp_json"] else None,
                reason=r["reason"],
                reviewer=r["reviewer"],
                created_at=r["created_at"],
            )
            for r in rows
        ]

    def _row_to_finding(
        self, conn: sqlite3.Connection, r: sqlite3.Row
    ) -> FindingResponse:
        orig_severity: Severity = r["severity"]
        orig_owasp: list[str] = json.loads(r["owasp_json"])
        history = self._list_reviews_for_finding(conn, r["id"])

        action_to_status: dict[ReviewAction, ReviewStatus] = {
            "confirm": "confirmed",
            "modify": "modified",
            "dismiss": "dismissed",
        }
        review_status: ReviewStatus = "pending"
        effective_severity: Severity = orig_severity
        effective_owasp: list[str] = list(orig_owasp)

        for rev in history:
            review_status = action_to_status[rev.action]
            if rev.action == "modify":
                if rev.severity is not None:
                    effective_severity = rev.severity
                if rev.owasp is not None:
                    effective_owasp = list(rev.owasp)

        return FindingResponse(
            id=r["id"],
            run_id=r["run_id"],
            test_id=r["test_id"],
            test_name=r["test_name"],
            category=r["category"],
            owasp=orig_owasp,
            severity=orig_severity,
            verdict=r["verdict"],
            attempt_counts=json.loads(r["attempt_counts_json"]),
            summary=r["summary"],
            evidence=json.loads(r["evidence_json"]),
            status=r["status"],
            review_status=review_status,
            effective_severity=effective_severity,
            effective_owasp=effective_owasp,
            review_history=history,
            created_at=r["created_at"],
        )

    def list_findings(self, run_id: Optional[str] = None) -> list[FindingResponse]:
        with self._connect() as conn:
            if run_id is not None:
                rows = conn.execute(
                    "SELECT * FROM findings WHERE run_id = ? ORDER BY created_at ASC",
                    (run_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM findings ORDER BY created_at DESC"
                ).fetchall()
            return [self._row_to_finding(conn, r) for r in rows]

    def get_finding(self, finding_id: str) -> Optional[FindingResponse]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM findings WHERE id = ?", (finding_id,)
            ).fetchone()
            return self._row_to_finding(conn, row) if row else None

    def add_review(
        self,
        review_id: str,
        finding_id: str,
        action: ReviewAction,
        severity: Optional[Severity],
        owasp: Optional[list[str]],
        reason: str,
        reviewer: str,
    ) -> ReviewResponse:
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO reviews (
                    id, finding_id, action, severity, owasp_json, reason, reviewer, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    review_id,
                    finding_id,
                    action,
                    severity,
                    json.dumps(owasp) if owasp is not None else None,
                    reason,
                    reviewer,
                    now,
                ),
            )
        return ReviewResponse(
            id=review_id,
            finding_id=finding_id,
            action=action,
            severity=severity,
            owasp=owasp,
            reason=reason,
            reviewer=reviewer,
            created_at=now,
        )
