#!/usr/bin/env python3
"""Probe whether relaxed BOASan metadata recovers optimized false negatives."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def _run(command: list[str], *, env: dict[str, str] | None = None, timeout: int = 30) -> dict[str, Any]:
    try:
        completed = subprocess.run(
            command,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
        output = completed.stdout + completed.stderr
        return {
            "returncode": completed.returncode,
            "reported": "BOASan: intra-object overflow" in output,
            "output": output[-12000:],
            "timed_out": False,
        }
    except subprocess.TimeoutExpired as exc:
        output = (exc.stdout or "") + (exc.stderr or "")
        return {
            "returncode": None,
            "reported": "BOASan: intra-object overflow" in output,
            "output": output[-12000:],
            "timed_out": True,
        }


def _metadata_entry_count(path: Path) -> int:
    if not path.exists():
        return 0
    count = 0
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                count += 1
    return count


def _select_cases(matrix_dir: Path, configs: list[str], max_per_key: int) -> list[dict[str, Any]]:
    selected: list[dict[str, Any]] = []
    seen: Counter[tuple[str, str, str]] = Counter()
    for config in configs:
        result_path = matrix_dir / "true" / config / "experiment_results.jsonl"
        if not result_path.exists():
            continue
        for row in _load_jsonl(result_path):
            if not row.get("expected_bug"):
                continue
            if row.get("boasan_trap_reported"):
                continue
            pattern = str(row.get("access_pattern") or "unknown")
            operation = str(row.get("operation") or pattern)
            key = (config, pattern, operation)
            if seen[key] >= max_per_key:
                continue
            seen[key] += 1
            selected.append(row)
    return selected


def run_probe(args: argparse.Namespace) -> dict[str, Any]:
    matrix_dir = Path(args.matrix_dir).resolve()
    boasan_root = Path(args.boasan_root).resolve()
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    runtime_so = Path(args.runtime_so).resolve() if args.runtime_so else boasan_root / "build" / "runtime" / "libboasan_rt.so"
    cases = _select_cases(matrix_dir, args.config, args.max_per_key)
    results: list[dict[str, Any]] = []

    for row in cases:
        case_id = row["id"]
        config = Path(row["trap_analysis_dir"]).parents[2].name
        case_dir = out_dir / config / case_id
        case_dir.mkdir(parents=True, exist_ok=True)

        metadata = case_dir / "relaxed.meta"
        metadata_summary = case_dir / "relaxed_summary.json"
        preload_command = [
            sys.executable,
            "-m",
            "boasan.cli",
            "preload-metadata",
            "--analysis-dir",
            row["trap_analysis_dir"],
            "--metadata",
            str(metadata),
            "--summary",
            str(metadata_summary),
            "--include-indexed-fields",
            "--include-layout-gaps",
        ]
        metadata_run = _run(preload_command, timeout=args.tool_timeout)
        metadata_entries = _metadata_entry_count(metadata)

        env = os.environ.copy()
        env["LD_PRELOAD"] = str(runtime_so)
        env["BOASAN_PRELOAD_METADATA"] = str(metadata)

        preload_run = {"returncode": None, "reported": False, "output": "", "timed_out": False}
        if metadata_entries > 0 and Path(row["normal_binary"]).exists():
            preload_run = _run([row["normal_binary"]], env=env, timeout=args.run_timeout)

        trap_metadata = case_dir / "relaxed.trap"
        trap_binary = case_dir / "trap_patched"
        trap_command = [
            sys.executable,
            "-m",
            "boasan.cli",
            "trap-patch",
            "--binary",
            row["normal_binary"],
            "--analysis-dir",
            row["trap_analysis_dir"],
            "--out",
            str(trap_binary),
            "--metadata",
            str(trap_metadata),
        ]
        trap_patch_run = _run(trap_command, timeout=args.tool_timeout)
        trap_entries = _metadata_entry_count(trap_metadata)
        trap_run = {"returncode": None, "reported": False, "output": "", "timed_out": False}
        if metadata_entries > 0 and trap_entries > 0 and trap_binary.exists():
            trap_env = env.copy()
            trap_env["BOASAN_TRAP_METADATA"] = str(trap_metadata)
            trap_run = _run([str(trap_binary)], env=trap_env, timeout=args.run_timeout)

        results.append(
            {
                "config": config,
                "id": case_id,
                "access_pattern": row.get("access_pattern"),
                "operation": row.get("operation"),
                "normal_binary": row.get("normal_binary"),
                "analysis_dir": row.get("trap_analysis_dir"),
                "original_preload_metadata_entries": row.get("boasan_preload_metadata_entries"),
                "original_trap_layout_metadata_entries": row.get("trap_layout_metadata_entries"),
                "original_trap_patch_count": row.get("trap_patch_count"),
                "relaxed_metadata_entries": metadata_entries,
                "relaxed_trap_entries": trap_entries,
                "metadata_returncode": metadata_run["returncode"],
                "preload_reported": preload_run["reported"],
                "preload_returncode": preload_run["returncode"],
                "preload_timed_out": preload_run["timed_out"],
                "trap_patch_returncode": trap_patch_run["returncode"],
                "trap_reported": trap_run["reported"],
                "trap_returncode": trap_run["returncode"],
                "trap_timed_out": trap_run["timed_out"],
            }
        )

    summary: dict[str, Any] = {
        "matrix_dir": str(matrix_dir),
        "boasan_root": str(boasan_root),
        "runtime_so": str(runtime_so),
        "case_count": len(results),
        "results": results,
        "by_config": {},
    }
    by_config: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for result in results:
        by_config[result["config"]].append(result)
    for config, rows in sorted(by_config.items()):
        summary["by_config"][config] = {
            "cases": len(rows),
            "metadata_recovered": sum(1 for item in rows if item["relaxed_metadata_entries"] > 0),
            "trap_points_recovered": sum(1 for item in rows if item["relaxed_trap_entries"] > 0),
            "preload_reports": sum(1 for item in rows if item["preload_reported"]),
            "trap_reports": sum(1 for item in rows if item["trap_reported"]),
        }

    (out_dir / "optimized_recovery_probe.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    _write_markdown(out_dir / "optimized_recovery_probe.md", summary)
    return summary


def _write_markdown(path: Path, summary: dict[str, Any]) -> None:
    lines = [
        "# Optimized-Code Recovery Probe",
        "",
        "This probe reruns selected O1/O2 false negatives with relaxed BOASan sidecar metadata.",
        "",
        "| Config | Cases | Metadata recovered | Trap points recovered | Preload reports | Trap reports |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for config, row in sorted(summary["by_config"].items()):
        lines.append(
            f"| {config} | {row['cases']} | {row['metadata_recovered']} | "
            f"{row['trap_points_recovered']} | {row['preload_reports']} | {row['trap_reports']} |"
        )
    lines.extend(["", "## Cases", ""])
    lines.append(
        "| Config | Case | Pattern | Operation | Metadata | Trap points | Preload | Trap |"
    )
    lines.append("| --- | --- | --- | --- | ---: | ---: | --- | --- |")
    for row in summary["results"]:
        lines.append(
            f"| {row['config']} | {row['id']} | {row['access_pattern']} | {row['operation']} | "
            f"{row['relaxed_metadata_entries']} | {row['relaxed_trap_entries']} | "
            f"{'report' if row['preload_reported'] else 'clean'} | "
            f"{'report' if row['trap_reported'] else 'clean'} |"
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--matrix-dir", required=True, help="Existing optimization matrix directory")
    parser.add_argument("--boasan-root", required=True, help="BOASan checkout used to rerun tools")
    parser.add_argument("--out", required=True, help="Output directory")
    parser.add_argument("--runtime-so", help="Path to libboasan_rt.so")
    parser.add_argument(
        "--config",
        action="append",
        default=[],
        help="Matrix config to probe; repeatable",
    )
    parser.add_argument("--max-per-key", type=int, default=1, help="Cases per config/pattern/operation")
    parser.add_argument("--tool-timeout", type=int, default=30)
    parser.add_argument("--run-timeout", type=int, default=20)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if not args.config:
        args.config = ["o1_nopie_unstripped", "o2_nopie_unstripped"]
    summary = run_probe(args)
    print(f"wrote optimized recovery probe: cases={summary['case_count']} out={args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
