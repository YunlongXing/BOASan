#!/usr/bin/env python3
"""Run the released EffectiveSan compiler on the source-available C suite."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from pathlib import Path


BOUNDS_RE = re.compile(r"#bounds errors\s*=\s*(\d+)")
TYPE_RE = re.compile(r"#type errors\s*=\s*(\d+)")


def run_to_files(command: list[str], stdout: Path, stderr: Path, timeout: int, env: dict[str, str]) -> dict:
    with stdout.open("wb") as out, stderr.open("wb") as err:
        try:
            result = subprocess.run(command, stdout=out, stderr=err, timeout=timeout, env=env, check=False)
            return {"returncode": result.returncode, "timed_out": False}
        except subprocess.TimeoutExpired:
            return {"returncode": None, "timed_out": True}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--compat-lib", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--compile-timeout", type=int, default=60)
    parser.add_argument("--run-timeout", type=int, default=15)
    args = parser.parse_args()

    cases = json.loads(args.manifest.read_text())["cases"]
    args.out.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["LD_LIBRARY_PATH"] = str(args.compat_lib) + (":" + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else "")
    flags = ["-O2", "-g", "-fsanitize=effective", "-fno-pie", "-Wl,-no-pie", "-fno-omit-frame-pointer", "-fno-stack-protector"]
    rows = []
    for case in cases:
        case_id = case["id"]
        source = args.manifest.parent / case["source"]
        binary = args.out / case_id
        build = run_to_files([str(args.compiler), *flags, str(source), "-o", str(binary)], args.out / f"{case_id}.build.stdout", args.out / f"{case_id}.build.stderr", args.compile_timeout, env)
        row = {"id": case_id, "expected_bug": case["expected_bug"], "source": str(source), "build": build}
        if build["returncode"] == 0:
            execution = run_to_files([str(binary)], args.out / f"{case_id}.run.stdout", args.out / f"{case_id}.run.stderr", args.run_timeout, env)
            log = (args.out / f"{case_id}.run.stderr").read_text(errors="replace")
            bounds = [int(v) for v in BOUNDS_RE.findall(log)]
            types = [int(v) for v in TYPE_RE.findall(log)]
            row.update(run=execution, bounds_errors=bounds[-1] if bounds else None, type_errors=types[-1] if types else None, subobject_marker="SUBOBJECT BOUNDS ERROR" in log, other_bounds_marker="BOUNDS ERROR" in log)
            if execution["timed_out"] or (row["bounds_errors"] is None and row["type_errors"] is None):
                row["status"] = "run_inconclusive"
            else:
                row["status"] = "reported_bounds" if row["bounds_errors"] and row["bounds_errors"] > 0 else "no_bounds_report"
        else:
            row["status"] = "compile_unsupported"
        rows.append(row)
        print(f"{case_id}: {row['status']}", flush=True)

    evaluable = [r for r in rows if r["status"] in {"reported_bounds", "no_bounds_report"}]
    summary = {
        "tool": "EffectiveSan v0.1.1-alpha",
        "compiler": str(args.compiler),
        "flags": flags,
        "manifest": str(args.manifest),
        "rows": rows,
        "counts": {
            "total": len(rows),
            "compiled": sum(r["build"]["returncode"] == 0 for r in rows),
            "evaluable": len(evaluable),
            "tp": sum(r["expected_bug"] and r["status"] == "reported_bounds" for r in evaluable),
            "fn": sum(r["expected_bug"] and r["status"] == "no_bounds_report" for r in evaluable),
            "fp": sum(not r["expected_bug"] and r["status"] == "reported_bounds" for r in evaluable),
            "tn": sum(not r["expected_bug"] and r["status"] == "no_bounds_report" for r in evaluable),
            "unsupported_or_inconclusive": sum(r["status"] not in {"reported_bounds", "no_bounds_report"} for r in rows),
        },
    }
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary["counts"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
