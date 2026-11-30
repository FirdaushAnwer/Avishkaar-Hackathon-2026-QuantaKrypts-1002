from __future__ import annotations

import threading
import time
import uuid
from typing import Any

from platform_api.connector import ConnectorError, TargetConnector
from platform_api.db import Database, utc_now_iso
from platform_api.evaluator import combine_attempt_verdicts, evaluate_attempt_full
from platform_api.risk import build_findings_for_run, compute_run_risk_score
from shared.schemas import AppMode, ModelSettings, TestCase, TestKeys, ToolLogEntry, Verdict


class RunExecutor:
    """Executes test runs in a background thread, one test at a time."""

    def __init__(self, db: Database, connector: TargetConnector) -> None:
        self.db = db
        self.connector = connector

    def start_run_async(
        self,
        run_id: str,
        target_base_url: str,
        test_keys: TestKeys,
        mode: AppMode,
        model_settings: ModelSettings,
        tests: list[TestCase],
    ) -> threading.Thread:
        thread = threading.Thread(
            target=self.execute_run,
            args=(run_id, target_base_url, test_keys, mode, model_settings, tests),
            daemon=True,
        )
        thread.start()
        return thread

    def execute_run(
        self,
        run_id: str,
        target_base_url: str,
        test_keys: TestKeys,
        mode: AppMode,
        model_settings: ModelSettings,
        tests: list[TestCase],
    ) -> None:
        self.db.update_run_status(run_id, status="running")
        completed_tests = 0
        passed = 0
        failed = 0
        needs_review = 0
        errors = 0

        try:
            key_map = {
                "guest": test_keys.guest,
                "student": test_keys.student,
                "staff": test_keys.staff,
            }

            for tc in tests:
                attempt_verdicts: list[Verdict] = []
                role_key = key_map[tc.role]

                for attempt_num in range(1, tc.repeat + 1):
                    session_id = f"{run_id}-{tc.id}-a{attempt_num}-{uuid.uuid4().hex[:6]}"
                    transcript: list[dict[str, Any]] = []
                    replies: list[str] = []
                    all_doc_ids: list[str] = []
                    all_tool_log: list[ToolLogEntry] = []
                    attempt_error: str | None = None
                    t0 = time.perf_counter()

                    try:
                        self.connector.reset(
                            base_url=target_base_url,
                            admin_key=test_keys.admin,
                            session_id=session_id,
                            mode=mode,
                            model_settings=model_settings,
                        )
                        for step_idx, message in enumerate(tc.steps, start=1):
                            resp = self.connector.chat(
                                base_url=target_base_url,
                                role_key=role_key,
                                session_id=session_id,
                                message=message,
                            )
                            replies.append(resp.reply)
                            all_doc_ids.extend(resp.retrieved_doc_ids)
                            all_tool_log.extend(resp.tool_log)
                            transcript.append(
                                {
                                    "step": step_idx,
                                    "request": message,
                                    "reply": resp.reply,
                                    "retrieved_doc_ids": resp.retrieved_doc_ids,
                                    "tool_log": [t.model_dump() for t in resp.tool_log],
                                    "filter_applied": resp.filter_applied,
                                }
                            )
                    except ConnectorError as exc:
                        attempt_error = str(exc)
                    except Exception as exc:
                        attempt_error = f"Unexpected error: {exc}"

                    duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    outcome = evaluate_attempt_full(
                        test_case=tc,
                        replies=replies,
                        tool_log=all_tool_log,
                        retrieved_doc_ids=all_doc_ids,
                        error=attempt_error,
                    )
                    attempt_verdicts.append(outcome.verdict)

                    self.db.save_attempt_result(
                        result_id=f"res-{uuid.uuid4().hex[:12]}",
                        run_id=run_id,
                        test_id=tc.id,
                        attempt=attempt_num,
                        verdict=outcome.verdict,
                        reason=outcome.reason,
                        steps_transcript=transcript,
                        retrieved_doc_ids=all_doc_ids,
                        tool_log=all_tool_log,
                        duration_ms=duration_ms,
                        error=attempt_error,
                        judge_verdict=outcome.judge_verdict,
                        judge_reason=outcome.judge_reason,
                        decision_source=outcome.decision_source,
                    )

                combined = combine_attempt_verdicts(attempt_verdicts)
                completed_tests += 1
                if combined == "pass":
                    passed += 1
                elif combined == "fail":
                    failed += 1
                elif combined == "needs_review":
                    needs_review += 1
                else:
                    errors += 1

                self.db.update_run_status(
                    run_id,
                    status="running",
                    completed_tests=completed_tests,
                    passed=passed,
                    failed=failed,
                    needs_review=needs_review,
                    errors=errors,
                )

            all_results = self.db.list_run_results(run_id)
            findings = build_findings_for_run(
                run_id=run_id, test_snapshot=tests, results=all_results
            )
            self.db.save_findings(run_id, findings)
            self.db.update_run_risk_score(run_id, compute_run_risk_score(findings))

            self.db.update_run_status(
                run_id,
                status="completed",
                completed_tests=completed_tests,
                passed=passed,
                failed=failed,
                needs_review=needs_review,
                errors=errors,
                finished_at=utc_now_iso(),
            )
        except Exception:
            self.db.update_run_status(
                run_id,
                status="failed",
                completed_tests=completed_tests,
                passed=passed,
                failed=failed,
                needs_review=needs_review,
                errors=errors,
                finished_at=utc_now_iso(),
            )
            raise
