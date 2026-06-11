#!/usr/bin/env python3
"""Run source-available sanitizer baselines on BOASan CVE-derived harnesses."""

from __future__ import annotations

import argparse
import json
import statistics
import subprocess
from pathlib import Path
from typing import Any


SANITIZERS = {
    "asan": {
        "flags": ["-O0", "-g", "-fsanitize=address"],
        "report_markers": ["ERROR: AddressSanitizer"],
    },
    "ubsan_bounds": {
        "flags": ["-O1", "-g", "-fsanitize=bounds", "-fno-sanitize-recover=all"],
        "report_markers": ["runtime error:", "index out of bounds"],
    },
    "object_size": {
        "flags": ["-O1", "-g", "-fsanitize=object-size", "-fno-sanitize-recover=all"],
        "report_markers": ["runtime error:", "insufficient space", "object-size"],
    },
    "fortify": {
        "flags": ["-O2", "-g", "-D_FORTIFY_SOURCE=2"],
        "report_markers": ["buffer overflow detected", "fortify", "stack smashing detected"],
    },
}


COMMON_FLAGS = [
    "-w",
    "-fno-pie",
    "-no-pie",
    "-fno-omit-frame-pointer",
    "-fno-stack-protector",
]


def _load_manifest(path: Path) -> tuple[Path, list[dict[str, Any]]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    cases = data.get("cases", [])
    if not isinstance(cases, list):
        raise ValueError("manifest cases must be a list")
    return path.parent, [case for case in cases if isinstance(case, dict)]


def _compile(cc: str, source: Path, output: Path, flags: list[str], timeout: int) -> tuple[bool, str]:
    output.parent.mkdir(parents=True, exist_ok=True)
    cmd = [cc, *COMMON_FLAGS, *flags, str(source), "-o", str(output)]
    try:
        completed = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        return False, (exc.stdout or "")[-4000:]
    return completed.returncode == 0, completed.stdout[-4000:]


def _run(binary: Path, timeout: int) -> tuple[int | None, str, bool]:
    try:
        completed = subprocess.run([str(binary)], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout or ""
        return None, output[-4000:], False
    return completed.returncode, completed.stdout[-4000:], completed.returncode != 0


def _reported(output: str, markers: list[str], returncode_nonzero: bool) -> bool:
    lowered = output.lower()
    if any(marker.lower() in lowered for marker in markers):
        return True
    return returncode_nonzero and "runtime error" in lowered


def _metric(rows: list[dict[str, Any]], sanitizer: str) -> dict[str, Any]:
    positives = [row for row in rows if row["expected_bug"]]
    negatives = [row for row in rows if not row["expected_bug"]]
    tp = sum(1 for row in positives if row["reported"])
    fp = sum(1 for row in negatives if row["reported"])
    return {
        "sanitizer": sanitizer,
        "compiled": sum(1 for row in rows if row["compiled"]),
        "cases": len(rows),
        "true_positive": tp,
        "false_negative": len(positives) - tp,
        "false_positive": fp,
        "true_negative": len(negatives) - fp,
        "recall": tp / len(positives) if positives else None,
        "false_positive_rate": fp / len(negatives) if negatives else None,
    }


def _write_outputs(out: Path, summary: dict[str, Any]) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "source_sanitizer_baselines.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    lines = [
        "# Source-Available Sanitizer Baselines",
        "",
        f"- Manifest: `{summary.get('manifest')}`",
        f"- Case count: `{summary.get('case_count')}`",
        "",
        "| Sanitizer | Compiled | TP | FN | FP | TN | Recall | FPR |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for row in summary["metrics"]:
        lines.append(
            "| {sanitizer} | {compiled}/{cases} | {tp} | {fn} | {fp} | {tn} | {recall} | {fpr} |".format(
                sanitizer=row["sanitizer"],
                compiled=row["compiled"],
                cases=row["cases"],
                tp=row["true_positive"],
                fn=row["false_negative"],
                fp=row["false_positive"],
                tn=row["true_negative"],
                recall="n/a" if row["recall"] is None else f"{row['recall']:.3f}",
                fpr="n/a" if row["false_positive_rate"] is None else f"{row['false_positive_rate']:.3f}",
            )
        )
    lines.append("")
    lines.append("These are source-required baselines. They are not binary-only and are reported only to contextualize ASan-like object-boundary behavior.")
    lines.append("")
    (out / "source_sanitizer_baselines.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", default="datasets/cve/manifest.yaml")
    parser.add_argument("--out", required=True)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--compile-timeout", type=int, default=60)
    parser.add_argument("--run-timeout", type=int, default=10)
    args = parser.parse_args()

    root, cases = _load_manifest(Path(args.manifest))
    cases = [case for case in cases if case.get("source")]
    if args.limit:
        cases = cases[: args.limit]
    out = Path(args.out)
    all_rows: list[dict[str, Any]] = []
    metrics = []
    for sanitizer, cfg in SANITIZERS.items():
        rows: list[dict[str, Any]] = []
        for case in cases:
            source = root / str(case["source"])
            binary = out / "build" / sanitizer / str(case["id"])
            compiled, compile_log = _compile(args.cc, source, binary, cfg["flags"], args.compile_timeout)
            row = {
                "sanitizer": sanitizer,
                "case": case.get("id"),
                "cve": case.get("cve_id"),
                "expected_bug": bool(case.get("expected_bug")),
                "compiled": compiled,
                "compile_log": compile_log,
                "reported": False,
                "returncode": None,
                "run_log": "",
            }
            if compiled:
                returncode, run_log, nonzero = _run(binary, args.run_timeout)
                row["returncode"] = returncode
                row["run_log"] = run_log
                row["reported"] = _reported(run_log, cfg["report_markers"], nonzero)
            rows.append(row)
            all_rows.append(row)
        metrics.append(_metric(rows, sanitizer))

    summary = {
        "manifest": str(Path(args.manifest)),
        "case_count": len(cases),
        "sanitizers": list(SANITIZERS),
        "metrics": metrics,
        "rows": all_rows,
    }
    _write_outputs(out, summary)
    print(
        "wrote source sanitizer baselines to {out}: {metrics}".format(
            out=out,
            metrics=", ".join(f"{m['sanitizer']} TP={m['true_positive']} FP={m['false_positive']}" for m in metrics),
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
