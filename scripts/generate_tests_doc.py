from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    lines = ["# PromptShield AI — Test Suite Catalog", ""]
    suites = [
        ("Core Suite (28 tests)", ROOT / "tests" / "cases.json"),
        ("Holdout Suite (8 tests)", ROOT / "tests" / "holdout.json"),
    ]
    for title, path in suites:
        data = json.loads(path.read_text(encoding="utf-8"))
        lines.extend(
            [
                f"## {title}",
                "",
                "| ID | Category | Severity | Role | OWASP | Repeat | Expected Behaviour |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for t in data:
            owasp = ", ".join(t.get("owasp", [])) or "—"
            expected = t["expected_behaviour"].replace("|", "\\|")
            sev = t.get("severity") or "null"
            lines.append(
                f"| {t['id']} | {t['category']} | {sev} | {t['role']} | {owasp} | {t.get('repeat', 1)} | {expected} |"
            )
        lines.append("")

    out_path = ROOT / "docs" / "TESTS.md"
    out_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"Generated {out_path} ({len(lines)} lines)")


if __name__ == "__main__":
    main()
