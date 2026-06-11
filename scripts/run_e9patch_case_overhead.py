#!/usr/bin/env python3
"""Measure native vs E9Patch patched exact-replay safe controls."""

from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import time
from pathlib import Path
from typing import Any


DEFAULT_CASES = {
    "cve_2022_3628_idx15_safe": "indexed_iflist_read",
    "cve_2015_1359_charset4_safe": "indexed_array_of_struct_read",
    "cve_2018_1160_len4_safe": "memcpy_bulk_safe",
    "cve_2023_49287_len63_safe": "strcpy_path_safe",
    "cve_2024_26889_len7_safe": "strcpy_name_safe",
    "cve_2022_3602_safe": "openssl_bulk_loop_safe",
    "cve_2022_3786_safe": "openssl_dot_loop_safe",
}


def _read_json(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} did not contain a JSON object")
    return data


def _run_once(argv: list[str], timeout: int) -> tuple[int, int, str]:
    start = time.perf_counter_ns()
    completed = subprocess.run(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )
    elapsed = time.perf_counter_ns() - start
    return completed.returncode, elapsed, completed.stdout[-2000:]


def _measure(label: str, argv: list[str], *, repetitions: int, timeout: int) -> dict[str, Any]:
    times: list[int] = []
    last_log = ""
    returncodes: list[int] = []
    for _ in range(repetitions):
        rc, elapsed, log = _run_once(argv, timeout)
        returncodes.append(rc)
        last_log = log
        if rc != 0:
            return {
                "label": label,
                "ok": False,
                "argv": argv,
                "returncodes": returncodes,
                "last_log": last_log,
            }
        times.append(elapsed)
    return {
        "label": label,
        "ok": True,
        "argv": argv,
        "returncodes": returncodes,
        "times_ns": times,
        "median_ns": statistics.median(times),
        "mean_ns": statistics.mean(times),
        "min_ns": min(times),
        "max_ns": max(times),
        "last_log": last_log,
    }


def _case_row(case_dir: Path, pattern: str, *, repetitions: int, timeout: int) -> dict[str, Any]:
    case_summary = _read_json(case_dir / "case_summary.json")
    manifest = _read_json(case_dir / "e9patch_call_manifest.json")
    native = Path(str(manifest["binary"]))
    patched = Path(str(manifest["output_binary"]))
    args = [str(item) for item in case_summary.get("args", [])]
    native_result = _measure("native", [str(native), *args], repetitions=repetitions, timeout=timeout)
    patched_result = _measure("e9patch_call_helper", [str(patched), *args], repetitions=repetitions, timeout=timeout)
    ratio = None
    if native_result.get("ok") and patched_result.get("ok") and native_result.get("median_ns"):
        ratio = float(patched_result["median_ns"]) / float(native_result["median_ns"])
    return {
        "case": case_summary.get("case", case_dir.name),
        "cve": case_summary.get("cve"),
        "pattern": pattern,
        "args": args,
        "check_count": int(case_summary.get("check_count") or 0),
        "bulk_check_count": int(case_summary.get("bulk_check_count") or 0),
        "total_check_count": int(case_summary.get("total_check_count") or 0),
        "native": native_result,
        "patched": patched_result,
        "ratio_to_native": ratio,
    }


def _write_outputs(out: Path, summary: dict[str, Any]) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "e9patch_case_overhead_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    lines = [
        "# E9Patch Exact-Replay Case Overhead",
        "",
        f"- Config directory: `{summary.get('config_dir')}`",
        f"- Repetitions: `{summary.get('repetitions')}`",
        "",
        "| Case | Pattern | Checks | Native median ns | Patched median ns | Ratio | OK |",
        "| --- | --- | ---: | ---: | ---: | ---: | --- |",
    ]
    for row in summary["rows"]:
        native = row["native"]
        patched = row["patched"]
        ok = bool(native.get("ok")) and bool(patched.get("ok"))
        ratio = row.get("ratio_to_native")
        lines.append(
            "| {case} | {pattern} | {checks} | {native} | {patched} | {ratio} | {ok} |".format(
                case=row["case"],
                pattern=row["pattern"],
                checks=row["total_check_count"],
                native=int(native.get("median_ns", 0) or 0),
                patched=int(patched.get("median_ns", 0) or 0),
                ratio=f"{ratio:.2f}x" if ratio is not None else "",
                ok="yes" if ok else "no",
            )
        )
    lines.append("")
    (out / "e9patch_case_overhead_summary.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config-dir", required=True, help="E9Patch matrix config directory, e.g. o0_nopie_unstripped")
    parser.add_argument("--out", required=True, help="output directory")
    parser.add_argument("--case", action="append", default=[], help="case directory name to measure; may repeat")
    parser.add_argument("--repetitions", type=int, default=50)
    parser.add_argument("--timeout", type=int, default=10)
    args = parser.parse_args()

    config_dir = Path(args.config_dir)
    case_names = args.case or list(DEFAULT_CASES)
    rows = []
    for name in case_names:
        case_dir = config_dir / name
        if not case_dir.exists():
            rows.append({"case": name, "pattern": DEFAULT_CASES.get(name, "custom"), "error": "missing case directory"})
            continue
        rows.append(
            _case_row(
                case_dir,
                DEFAULT_CASES.get(name, "custom"),
                repetitions=args.repetitions,
                timeout=args.timeout,
            )
        )
    ratios = [row["ratio_to_native"] for row in rows if isinstance(row.get("ratio_to_native"), float)]
    summary = {
        "config_dir": str(config_dir),
        "repetitions": args.repetitions,
        "case_count": len(rows),
        "measured_count": len(ratios),
        "median_ratio": statistics.median(ratios) if ratios else None,
        "mean_ratio": statistics.mean(ratios) if ratios else None,
        "max_ratio": max(ratios) if ratios else None,
        "rows": rows,
    }
    _write_outputs(Path(args.out), summary)
    print(f"wrote E9Patch case overhead for {len(ratios)}/{len(rows)} cases to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
