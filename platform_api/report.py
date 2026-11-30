from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from platform_api.risk import _SEVERITY_WEIGHTS, compute_run_risk_score
from shared.schemas import (
    AttemptResult,
    ConfigWarning,
    CoverageResponse,
    FindingResponse,
    RunSummary,
    TargetResponse,
)

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def _compute_original_risk_score(findings: list[FindingResponse]) -> float:
    total = 0.0
    for f in findings:
        weight = _SEVERITY_WEIGHTS.get(f.severity, 5.0)
        if f.status == "unverified":
            weight *= 0.5
        total += weight
    return round(min(100.0, total), 2)


def render_run_report_html(
    run: RunSummary,
    target: TargetResponse,
    coverage: CoverageResponse,
    findings: list[FindingResponse],
    results: list[AttemptResult],
    config_warnings: list[ConfigWarning],
) -> str:
    """Render a self-contained, auto-escaped HTML report for a run."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(enabled_extensions=("html", "xml"), default_for_string=True),
    )
    template = env.get_template("report.html")
    error_results = [r for r in results if r.verdict == "error"]
    original_risk = _compute_original_risk_score(findings)
    reviewed_risk = compute_run_risk_score(findings)

    return template.render(
        run=run,
        target=target,
        coverage=coverage,
        findings=findings,
        config_warnings=config_warnings,
        error_results=error_results,
        original_risk_score=original_risk,
        reviewed_risk_score=reviewed_risk,
    )
