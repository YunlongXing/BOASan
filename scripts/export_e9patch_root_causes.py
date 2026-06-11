#!/usr/bin/env python3
"""Export paper-facing root-cause tables for E9Patch matrix misses."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path
from typing import Any


PAPER_NOTES = {
    "stripped_no_helper_site": (
        "Stripped O0 bulk/string site without a concrete helper. The binary "
        "still contains the bug shape, but this MVP backend did not recover a "
        "call-helper site after symbol/function-context loss."
    ),
    "optimized_no_helper_site": (
        "Optimized code removed or rewrote the simple indexed/bulk evidence "
        "needed by the current helper-site recognizer. Counted as backend "
        "coverage loss, not as a runtime classification."
    ),
    "patched_but_no_report_stripped_runtime_semantics": (
        "A helper was patched, but stripped O2 recovery collapsed or misplaced "
        "the effective field boundary, so the safe runtime predicate did not "
        "fire. Counted as a patched false negative."
    ),
}


def _load_summary(path: Path) -> dict[str, Any]:
    if path.is_dir():
        path = path / "e9patch_diagnosis_summary.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} did not contain a JSON object")
    return data


def _failure_rows(summary: dict[str, Any]) -> list[dict[str, Any]]:
    rows = summary.get("rows", [])
    if not isinstance(rows, list):
        return []
    failures = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        if str(row.get("outcome")) in {"TP", "TN"}:
            continue
        enriched = dict(row)
        enriched["paper_note"] = PAPER_NOTES.get(str(row.get("reason")), "Manual triage required.")
        failures.append(enriched)
    return failures


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    fields = [
        "config",
        "case",
        "cve",
        "expected_overflow",
        "outcome",
        "kind",
        "reason",
        "check_count",
        "bulk_check_count",
        "total_check_count",
        "compiled",
        "patched",
        "reported",
        "returncode",
        "paper_note",
    ]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({field: row.get(field) for field in fields})


def _write_json(path: Path, summary: dict[str, Any], rows: list[dict[str, Any]]) -> None:
    payload = {
        "matrix_dir": summary.get("matrix_dir"),
        "case_count": summary.get("case_count", 0),
        "failure_count": len(rows),
        "by_outcome": dict(Counter(str(row.get("outcome")) for row in rows)),
        "by_reason": dict(Counter(str(row.get("reason")) for row in rows)),
        "rows": rows,
    }
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _write_md(path: Path, summary: dict[str, Any], rows: list[dict[str, Any]]) -> None:
    by_reason = Counter(str(row.get("reason")) for row in rows)
    by_outcome = Counter(str(row.get("outcome")) for row in rows)
    lines = [
        "# E9Patch V5 Root-Cause Table",
        "",
        f"- Matrix: `{summary.get('matrix_dir')}`",
        f"- Total matrix rows: `{summary.get('case_count', 0)}`",
        f"- Rows requiring explanation: `{len(rows)}`",
        f"- Outcomes: `{dict(sorted(by_outcome.items()))}`",
        f"- Reasons: `{dict(sorted(by_reason.items()))}`",
        "",
        "Unsupported rows are backend coverage misses where no concrete helper "
        "site was available. They are reported separately from patched runtime "
        "false negatives.",
        "",
        "## Root-Cause Rows",
        "",
        "| Config | Case | CVE | Outcome | Kind | Reason | Checks | Patched | Note |",
        "| --- | --- | --- | --- | --- | --- | ---: | --- | --- |",
    ]
    for row in rows:
        checks = int(row.get("total_check_count") or 0)
        lines.append(
            "| {config} | {case} | {cve} | {outcome} | {kind} | {reason} | {checks} | {patched} | {note} |".format(
                config=row.get("config", ""),
                case=row.get("case", ""),
                cve=row.get("cve", ""),
                outcome=row.get("outcome", ""),
                kind=row.get("kind", ""),
                reason=row.get("reason", ""),
                checks=checks,
                patched="yes" if row.get("patched") else "no",
                note=str(row.get("paper_note", "")).replace("|", "\\|"),
            )
        )
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--diagnosis", required=True, help="e9patch_diagnosis_summary.json or containing directory")
    parser.add_argument("--out", required=True, help="output directory")
    args = parser.parse_args()

    summary = _load_summary(Path(args.diagnosis))
    rows = _failure_rows(summary)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    _write_json(out / "e9patch_root_causes.json", summary, rows)
    _write_csv(out / "e9patch_root_causes.csv", rows)
    _write_md(out / "e9patch_root_causes.md", summary, rows)
    print(f"wrote {len(rows)} root-cause rows to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
