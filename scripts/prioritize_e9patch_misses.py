#!/usr/bin/env python3
"""Prioritize E9Patch matrix misses by fix leverage."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any


FIX_BUCKETS = [
    {
        "id": "optimized_indexed_array_of_struct",
        "title": "Recover optimized indexed array-of-struct helper sites",
        "predicate": lambda row: row.get("reason") == "optimized_no_helper_site"
        and row.get("cve") == "CVE-2015-1359",
        "paper_note": (
            "Targets the PDFium exact replay rows where optimization rewrites the "
            "array-of-struct indexed access and the MVP cannot place a helper."
        ),
    },
    {
        "id": "stripped_bulk_string_callsite",
        "title": "Recover stripped bulk/string call-helper sites",
        "predicate": lambda row: row.get("reason") == "stripped_no_helper_site",
        "paper_note": (
            "Targets O0 stripped memcpy/strcpy rows where the bug shape is still "
            "present but the backend loses enough call/function context to skip "
            "helper generation."
        ),
    },
    {
        "id": "optimized_openssl_bulk_loop",
        "title": "Recover optimized OpenSSL incremented bulk-pointer contexts",
        "predicate": lambda row: row.get("reason") == "optimized_no_helper_site"
        and row.get("cve") in {"CVE-2022-3602", "CVE-2022-3786"},
        "paper_note": (
            "Targets optimized OpenSSL safe/overflow rows where incremented "
            "outptr-style bulk writes lose the simple helper-site evidence."
        ),
    },
    {
        "id": "stripped_o2_runtime_semantics",
        "title": "Fix stripped O2 runtime field semantics",
        "predicate": lambda row: row.get("reason") == "patched_but_no_report_stripped_runtime_semantics",
        "paper_note": (
            "Targets patched false negatives where a helper is inserted but the "
            "recovered field base/size no longer makes the runtime predicate fire."
        ),
    },
]


def _load(path: Path) -> dict[str, Any]:
    if path.is_dir():
        path = path / "e9patch_root_causes.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} did not contain a JSON object")
    return data


def _bucket_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    assigned: set[int] = set()
    buckets: list[dict[str, Any]] = []
    for spec in FIX_BUCKETS:
        matched = [row for index, row in enumerate(rows) if index not in assigned and spec["predicate"](row)]
        if not matched:
            continue
        for index, row in enumerate(rows):
            if index not in assigned and spec["predicate"](row):
                assigned.add(index)
        outcomes = Counter(str(row.get("outcome")) for row in matched)
        reasons = Counter(str(row.get("reason")) for row in matched)
        cves = Counter(str(row.get("cve")) for row in matched)
        configs = Counter(str(row.get("config")) for row in matched)
        buckets.append(
            {
                "id": spec["id"],
                "title": spec["title"],
                "row_count": len(matched),
                "positive_rows": sum(1 for row in matched if row.get("expected_overflow")),
                "negative_rows": sum(1 for row in matched if not row.get("expected_overflow")),
                "outcomes": dict(sorted(outcomes.items())),
                "reasons": dict(sorted(reasons.items())),
                "cves": dict(sorted(cves.items())),
                "configs": dict(sorted(configs.items())),
                "paper_note": spec["paper_note"],
            }
        )
    leftovers = [row for index, row in enumerate(rows) if index not in assigned]
    if leftovers:
        buckets.append(
            {
                "id": "manual_triage",
                "title": "Manual triage",
                "row_count": len(leftovers),
                "positive_rows": sum(1 for row in leftovers if row.get("expected_overflow")),
                "negative_rows": sum(1 for row in leftovers if not row.get("expected_overflow")),
                "outcomes": dict(sorted(Counter(str(row.get("outcome")) for row in leftovers).items())),
                "reasons": dict(sorted(Counter(str(row.get("reason")) for row in leftovers).items())),
                "cves": dict(sorted(Counter(str(row.get("cve")) for row in leftovers).items())),
                "configs": dict(sorted(Counter(str(row.get("config")) for row in leftovers).items())),
                "paper_note": "Rows not covered by current high-leverage buckets.",
            }
        )
    buckets.sort(key=lambda row: row["row_count"], reverse=True)
    return buckets


def _write_md(path: Path, payload: dict[str, Any]) -> None:
    lines = [
        "# E9Patch Miss Reduction Priorities",
        "",
        f"- Input rows: `{payload['input_failure_count']}`",
        f"- Bucketed rows: `{sum(row['row_count'] for row in payload['buckets'])}`",
        "",
        "| Priority | Bucket | Rows | Pos/Neg | Outcomes | CVEs | Note |",
        "| ---: | --- | ---: | --- | --- | --- | --- |",
    ]
    for index, bucket in enumerate(payload["buckets"], start=1):
        lines.append(
            "| {index} | {title} | {rows} | {pos}/{neg} | `{outcomes}` | `{cves}` | {note} |".format(
                index=index,
                title=bucket["title"],
                rows=bucket["row_count"],
                pos=bucket["positive_rows"],
                neg=bucket["negative_rows"],
                outcomes=bucket["outcomes"],
                cves=bucket["cves"],
                note=str(bucket["paper_note"]).replace("|", "\\|"),
            )
        )
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root-causes", required=True, help="e9patch_root_causes.json or containing directory")
    parser.add_argument("--out", required=True, help="output directory")
    args = parser.parse_args()

    root = _load(Path(args.root_causes))
    rows = root.get("rows", [])
    if not isinstance(rows, list):
        rows = []
    buckets = _bucket_rows([row for row in rows if isinstance(row, dict)])
    payload = {
        "input": str(args.root_causes),
        "input_failure_count": len(rows),
        "buckets": buckets,
    }
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "e9patch_miss_priorities.json").write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _write_md(out / "e9patch_miss_priorities.md", payload)
    print(f"wrote {len(buckets)} E9Patch miss priority buckets to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
