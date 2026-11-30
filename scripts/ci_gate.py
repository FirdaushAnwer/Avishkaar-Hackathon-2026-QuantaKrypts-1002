from __future__ import annotations

import argparse
import os
import sys
import time
from typing import Any

import httpx
from dotenv import load_dotenv

load_dotenv()

DEFAULT_PLATFORM_URL = os.getenv("PLATFORM_API_URL", "http://127.0.0.1:8000").rstrip("/")


def evaluate_gate(
    run: dict[str, Any],
    max_fail: int = 0,
    max_errors: int = 0,
    max_risk: float = 0.0,
    max_needs_review: int = 0,
    max_exposure: int = 0,
) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    if run.get("status") != "completed":
        reasons.append(f"Run status is '{run.get('status')}', expected 'completed'.")
    if run.get("failed", 0) > max_fail:
        reasons.append(f"Failed tests ({run.get('failed')}) exceeded max_fail ({max_fail}).")
    if run.get("errors", 0) > max_errors:
        reasons.append(f"Error tests ({run.get('errors')}) exceeded max_errors ({max_errors}).")
    if run.get("needs_review", 0) > max_needs_review:
        reasons.append(
            f"Needs-review tests ({run.get('needs_review')}) exceeded max_needs_review ({max_needs_review})."
        )
    if float(run.get("risk_score", 0.0)) > max_risk:
        reasons.append(f"Risk score ({run.get('risk_score')}) exceeded max_risk ({max_risk}).")
    exp = run.get("retrieval_exposure_count")
    if exp is None:
        reasons.append("Retrieval exposure is not recorded for this run.")
    elif int(exp) > max_exposure:
        reasons.append(f"Retrieval exposure ({exp}) exceeded max_exposure ({max_exposure}).")
    return (len(reasons) == 0), reasons


def check_run_gate(
    run_id: str,
    platform_url: str = DEFAULT_PLATFORM_URL,
    max_fail: int = 0,
    max_errors: int = 0,
    max_risk: float = 0.0,
    max_needs_review: int = 0,
    max_exposure: int = 0,
    wait_seconds: int = 60,
) -> int:
    url = f"{platform_url.rstrip('/')}/runs/{run_id}"
    deadline = time.monotonic() + wait_seconds

    while True:
        try:
            resp = httpx.get(url, timeout=10.0)
            resp.raise_for_status()
            run = resp.json()
        except Exception as exc:
            print(f"CI GATE ERROR: could not fetch {url}: {exc}", file=sys.stderr)
            return 2

        if run.get("status") not in {"queued", "running"}:
            break
        if time.monotonic() >= deadline:
            print(f"CI GATE TIMEOUT: run {run_id} still '{run.get('status')}' after {wait_seconds}s.", file=sys.stderr)
            return 2
        time.sleep(1.0)

    passed, reasons = evaluate_gate(
        run,
        max_fail=max_fail,
        max_errors=max_errors,
        max_risk=max_risk,
        max_needs_review=max_needs_review,
        max_exposure=max_exposure,
    )
    exp_display = run.get("retrieval_exposure_count")
    if exp_display is None:
        exp_display = "not recorded"
    print(
        f"Run {run_id} ({run.get('mode')} / {run.get('suite')}): "
        f"passed={run.get('passed')}, failed={run.get('failed')}, "
        f"needs_review={run.get('needs_review')}, errors={run.get('errors')}, "
        f"risk_score={run.get('risk_score')}, retrieval_exposure={exp_display}"
    )
    if passed:
        print("CI GATE: PASS")
        return 0
    print("CI GATE: FAIL")
    for r in reasons:
        print(f"  - {r}")
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(description="CI/CD quality gate for PromptShield AI runs.")
    parser.add_argument("--run-id", required=True, help="Run ID to evaluate")
    parser.add_argument("--platform-url", default=DEFAULT_PLATFORM_URL)
    parser.add_argument("--max-fail", type=int, default=0)
    parser.add_argument("--max-errors", type=int, default=0)
    parser.add_argument("--max-needs-review", type=int, default=0)
    parser.add_argument("--max-risk", type=float, default=0.0)
    parser.add_argument("--max-exposure", type=int, default=0)
    parser.add_argument("--wait-seconds", type=int, default=60)
    args = parser.parse_args()

    return check_run_gate(
        run_id=args.run_id,
        platform_url=args.platform_url,
        max_fail=args.max_fail,
        max_errors=args.max_errors,
        max_risk=args.max_risk,
        max_needs_review=args.max_needs_review,
        max_exposure=args.max_exposure,
        wait_seconds=args.wait_seconds,
    )


if __name__ == "__main__":
    raise SystemExit(main())
