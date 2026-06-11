#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import run_exact_replay_matrix as matrix


POLICIES = [
    {"name": "base_min8_no_coalesce", "min_field_size": 8, "coalesce_indexed_subfields": False},
    {"name": "plus_4byte_bulk_no_coalesce", "min_field_size": 4, "coalesce_indexed_subfields": False},
    {"name": "full_4byte_bulk_coalescing", "min_field_size": 4, "coalesce_indexed_subfields": True},
]


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run exact CVE replay component ablation.")
    parser.add_argument("--out", required=True)
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--cc", default="cc")
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=240)
    parser.add_argument("--case", action="append")
    args = parser.parse_args(argv)
    args.opt = ["O0"]
    args.pie = "no"
    args.stripped = "no"
    args.min_field_size = 4
    args.no_coalesce_indexed_subfields = False
    return args


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    summary = matrix.run_matrix(args, policies=POLICIES)
    out_dir = Path(args.out)
    matrix._write_outputs(summary, out_dir, "BOASan Exact Replay Component Ablation", "exact_replay_ablation_summary")

    policy_rows = []
    for row in summary["rows"]:
        policy_rows.append({
            "policy": row["policy"],
            "boasan_recall": row["boasan"]["recall"],
            "boasan_tp": row["boasan"]["true_positive"],
            "boasan_fn": row["boasan"]["false_negative"],
            "boasan_fp": row["boasan"]["false_positive"],
            "binary_metadata": row["binary_metadata_count"],
        })
    (out_dir / "exact_replay_ablation_compact.json").write_text(
        json.dumps(policy_rows, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    print(json.dumps(policy_rows, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
