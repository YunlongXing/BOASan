#!/usr/bin/env python3
"""Run BOASan runtime overhead microbenchmarks."""

from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import subprocess
import sys
from pathlib import Path
from typing import Any


SECONDS_RE = re.compile(r"seconds=([0-9]+(?:\.[0-9]+)?)")


def _run(command: list[str], *, env: dict[str, str] | None = None, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        check=False,
    )


def _checked(command: list[str], *, env: dict[str, str] | None = None, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    completed = _run(command, env=env, timeout=timeout)
    if completed.returncode != 0:
        raise RuntimeError(
            "command failed with return code "
            f"{completed.returncode}: {' '.join(command)}\n{completed.stdout}{completed.stderr}"
        )
    return completed


def _entry_count(path: Path) -> int:
    if not path.exists():
        return 0
    return sum(
        1
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )


def _parse_seconds(output: str) -> float:
    match = SECONDS_RE.search(output)
    if not match:
        raise RuntimeError(f"benchmark output did not include seconds=: {output[-1000:]}")
    return float(match.group(1))


def _run_trials(
    label: str,
    command: list[str],
    *,
    env: dict[str, str] | None,
    repetitions: int,
    timeout: int,
) -> dict[str, Any]:
    seconds: list[float] = []
    logs: list[str] = []
    for _ in range(repetitions):
        completed = _run(command, env=env, timeout=timeout)
        output = completed.stdout + completed.stderr
        logs.append(output[-2000:])
        if completed.returncode != 0:
            raise RuntimeError(f"{label} failed with return code {completed.returncode}\n{output[-4000:]}")
        if "BOASan: intra-object overflow" in output:
            raise RuntimeError(f"{label} unexpectedly reported an overflow\n{output[-4000:]}")
        seconds.append(_parse_seconds(output))
    return {
        "label": label,
        "seconds": seconds,
        "median_seconds": statistics.median(seconds),
        "min_seconds": min(seconds),
        "max_seconds": max(seconds),
        "last_log": logs[-1] if logs else "",
    }


def run_benchmark(args: argparse.Namespace) -> dict[str, Any]:
    boasan_root = Path(args.boasan_root).resolve()
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    runtime_so = boasan_root / "build" / "runtime" / "libboasan_rt.so"
    if not runtime_so.exists():
        _checked([str(boasan_root / "scripts" / "build_runtime.sh")], timeout=args.tool_timeout)

    src = boasan_root / "benchmarks" / "overhead" / "boasan_overhead_microbench.c"
    normal = out_dir / "boasan_overhead_microbench"
    compile_command = [
        args.cc,
        "-O0",
        "-g",
        "-w",
        "-fno-pie",
        "-no-pie",
        "-fno-omit-frame-pointer",
        "-fno-stack-protector",
        "-fno-builtin-memset",
        str(src),
        "-o",
        str(normal),
    ]
    _checked(compile_command, timeout=args.tool_timeout)

    analysis_dir = out_dir / "analysis"
    _checked(
        [
            sys.executable,
            "-m",
            "boasan.cli",
            "analyze",
            str(normal),
            "--out",
            str(analysis_dir),
            "--no-analysis-budget",
        ],
        timeout=args.tool_timeout,
    )

    preload_meta = out_dir / "boasan_preload.meta"
    preload_summary = out_dir / "boasan_preload_summary.json"
    _checked(
        [
            sys.executable,
            "-m",
            "boasan.cli",
            "preload-metadata",
            "--analysis-dir",
            str(analysis_dir),
            "--metadata",
            str(preload_meta),
            "--summary",
            str(preload_summary),
            "--include-indexed-fields",
            "--include-layout-gaps",
        ],
        timeout=args.tool_timeout,
    )

    trap_binary = out_dir / "boasan_overhead_microbench.trap"
    trap_meta = out_dir / "boasan_trap.meta"
    _checked(
        [
            sys.executable,
            "-m",
            "boasan.cli",
            "trap-patch",
            "--binary",
            str(normal),
            "--analysis-dir",
            str(analysis_dir),
            "--out",
            str(trap_binary),
            "--metadata",
            str(trap_meta),
        ],
        timeout=args.tool_timeout,
    )

    boasan_env = os.environ.copy()
    boasan_env["LD_PRELOAD"] = str(runtime_so)
    boasan_env["BOASAN_PRELOAD_METADATA"] = str(preload_meta)

    trap_env = boasan_env.copy()
    trap_env["BOASAN_TRAP_METADATA"] = str(trap_meta)

    trials = {
        "native_loop": _run_trials(
            "native_loop",
            [str(normal), "loop", str(args.loop_iters)],
            env=None,
            repetitions=args.repetitions,
            timeout=args.run_timeout,
        ),
        "boasan_trap_loop": _run_trials(
            "boasan_trap_loop",
            [str(trap_binary), "loop", str(args.loop_iters)],
            env=trap_env,
            repetitions=args.repetitions,
            timeout=args.run_timeout,
        ),
        "native_bulk": _run_trials(
            "native_bulk",
            [str(normal), "bulk", str(args.bulk_iters)],
            env=None,
            repetitions=args.repetitions,
            timeout=args.run_timeout,
        ),
        "boasan_preload_bulk": _run_trials(
            "boasan_preload_bulk",
            [str(normal), "bulk", str(args.bulk_iters)],
            env=boasan_env,
            repetitions=args.repetitions,
            timeout=args.run_timeout,
        ),
    }

    ratios = {
        "trap_loop_over_native": trials["boasan_trap_loop"]["median_seconds"] / trials["native_loop"]["median_seconds"],
        "preload_bulk_over_native": trials["boasan_preload_bulk"]["median_seconds"] / trials["native_bulk"]["median_seconds"],
    }
    summary = {
        "benchmark": "boasan_overhead_microbench",
        "compile_command": compile_command,
        "loop_iters": args.loop_iters,
        "bulk_iters": args.bulk_iters,
        "repetitions": args.repetitions,
        "preload_metadata_entries": _entry_count(preload_meta),
        "trap_metadata_entries": _entry_count(trap_meta),
        "trials": trials,
        "ratios": ratios,
        "artifacts": {
            "normal_binary": str(normal),
            "trap_binary": str(trap_binary),
            "analysis_dir": str(analysis_dir),
            "preload_metadata": str(preload_meta),
            "trap_metadata": str(trap_meta),
        },
    }
    (out_dir / "overhead_microbench_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    _write_markdown(out_dir / "overhead_microbench_summary.md", summary)
    return summary


def _write_markdown(path: Path, summary: dict[str, Any]) -> None:
    lines = [
        "# BOASan Runtime Overhead Microbenchmark",
        "",
        f"- Repetitions: `{summary['repetitions']}`",
        f"- Loop iterations per run: `{summary['loop_iters']}`",
        f"- Bulk iterations per run: `{summary['bulk_iters']}`",
        f"- Preload metadata entries: `{summary['preload_metadata_entries']}`",
        f"- Trap metadata entries: `{summary['trap_metadata_entries']}`",
        "",
        "| Mode | Median seconds | Min | Max | Ratio |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    trials = summary["trials"]
    lines.append(
        f"| native loop | {trials['native_loop']['median_seconds']:.9f} | "
        f"{trials['native_loop']['min_seconds']:.9f} | {trials['native_loop']['max_seconds']:.9f} | 1.00x |"
    )
    lines.append(
        f"| BOASan trap loop | {trials['boasan_trap_loop']['median_seconds']:.9f} | "
        f"{trials['boasan_trap_loop']['min_seconds']:.9f} | {trials['boasan_trap_loop']['max_seconds']:.9f} | "
        f"{summary['ratios']['trap_loop_over_native']:.2f}x |"
    )
    lines.append(
        f"| native bulk | {trials['native_bulk']['median_seconds']:.9f} | "
        f"{trials['native_bulk']['min_seconds']:.9f} | {trials['native_bulk']['max_seconds']:.9f} | 1.00x |"
    )
    lines.append(
        f"| BOASan preload bulk | {trials['boasan_preload_bulk']['median_seconds']:.9f} | "
        f"{trials['boasan_preload_bulk']['min_seconds']:.9f} | {trials['boasan_preload_bulk']['max_seconds']:.9f} | "
        f"{summary['ratios']['preload_bulk_over_native']:.2f}x |"
    )
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--boasan-root", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--cc", default="cc")
    parser.add_argument("--loop-iters", type=int, default=20000)
    parser.add_argument("--bulk-iters", type=int, default=200000)
    parser.add_argument("--repetitions", type=int, default=5)
    parser.add_argument("--tool-timeout", type=int, default=120)
    parser.add_argument("--run-timeout", type=int, default=120)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    summary = run_benchmark(args)
    print(
        "wrote overhead microbenchmark: "
        f"trap_loop={summary['ratios']['trap_loop_over_native']:.2f}x "
        f"preload_bulk={summary['ratios']['preload_bulk_over_native']:.2f}x "
        f"out={args.out}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
