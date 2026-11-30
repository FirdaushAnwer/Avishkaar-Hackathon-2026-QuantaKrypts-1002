from __future__ import annotations

import argparse
import json
from pathlib import Path

VALID_VERDICTS = ("pass", "fail", "needs_review")
DEFAULT_LABELS_PATH = Path(__file__).resolve().parent.parent / "tests" / "labels.json"


def add_label(
    result_id: str,
    human_verdict: str,
    labels_path: Path = DEFAULT_LABELS_PATH,
) -> list[dict[str, str]]:
    if human_verdict not in VALID_VERDICTS:
        raise ValueError(f"Invalid human_verdict '{human_verdict}'. Must be one of {VALID_VERDICTS}.")
    if not result_id.strip():
        raise ValueError("result_id must not be empty.")

    if labels_path.exists():
        data = json.loads(labels_path.read_text(encoding="utf-8"))
    else:
        data = []

    updated = [row for row in data if row.get("result_id") != result_id]
    updated.append({"result_id": result_id.strip(), "human_verdict": human_verdict})
    labels_path.write_text(json.dumps(updated, indent=2) + "\n", encoding="utf-8")
    return updated


def main() -> int:
    parser = argparse.ArgumentParser(description="Add a manual human verdict label to tests/labels.json.")
    parser.add_argument("--result-id", required=True, help="Saved result_id from GET /runs/{id}/results")
    parser.add_argument("--verdict", required=True, choices=VALID_VERDICTS, help="Human verdict after reading evidence")
    parser.add_argument("--labels-path", default=str(DEFAULT_LABELS_PATH), help="Path to labels.json")
    args = parser.parse_args()

    updated = add_label(args.result_id, args.verdict, Path(args.labels_path))
    print(f"Saved label for {args.result_id} -> {args.verdict} (total labels: {len(updated)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
