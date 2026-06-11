from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .backends.e9patch_backend import write_e9_call_patch_outputs
from .metadata import write_json


ARG_PATTERNS = (
    re.compile(r"_idx(?P<value>\d+)_"),
    re.compile(r"_charset(?P<value>\d+)_"),
    re.compile(r"_len(?P<value>\d+)_"),
)

CASE_ARGS = {
    "cve_2022_3602_safe": "3602-safe",
    "cve_2022_3602_overflow": "3602-overflow",
    "cve_2022_3786_safe": "3786-safe",
    "cve_2022_3786_overflow": "3786-overflow",
}


def _case_arg(name: str) -> str | None:
    for token, value in CASE_ARGS.items():
        if token in name:
            return value
    for pattern in ARG_PATTERNS:
        match = pattern.search(f"{name}_")
        if match:
            return match.group("value")
    return None


def _expected_overflow(name: str) -> bool:
    lowered = name.lower()
    return "overflow" in lowered or "bug" in lowered


def _cve_id(name: str) -> str:
    match = re.match(r"(cve_\d{4}_\d+)", name)
    if not match:
        return "unknown"
    return match.group(1).replace("_", "-").upper()


def _normalize_returncode(returncode: int) -> int:
    if returncode < 0:
        return 128 + (-returncode)
    return returncode


def _run_binary(binary: Path, args: list[str], log_path: Path, *, cwd: Path, timeout: int) -> int | None:
    try:
        with log_path.open("wb") as log:
            completed = subprocess.run(
                [str(binary), *args],
                cwd=cwd,
                stdout=log,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                check=False,
            )
        return _normalize_returncode(completed.returncode)
    except subprocess.TimeoutExpired as exc:
        log_path.write_bytes((exc.stdout or b"") + (exc.stderr or b"") + b"\nBOASan batch: timeout\n")
        return None


def _outcome(expected: bool, reported: bool, supported: bool) -> str:
    if not supported:
        return "UNSUPPORTED_POS" if expected else "UNSUPPORTED_NEG"
    if expected and reported:
        return "TP"
    if expected and not reported:
        return "FN"
    if not expected and reported:
        return "FP"
    return "TN"


def _iter_cases(runs_root: Path, only: list[str]) -> list[Path]:
    cases = [path for path in runs_root.iterdir() if path.is_dir() and (path / "build/native").exists() and (path / "analysis").is_dir()]
    if only:
        cases = [path for path in cases if any(token in path.name for token in only)]
    return sorted(cases, key=lambda path: path.name)


def render_e9patch_batch_md(summary: dict[str, Any]) -> str:
    lines = [
        "# E9Patch Exact Replay Batch",
        "",
        f"- Runs root: `{summary['runs_root']}`",
        f"- Cases: `{summary['case_count']}`",
        f"- Supported: `{summary['supported_count']}`",
        f"- Patched: `{summary['patched_count']}`",
        f"- Reports: `{summary['report_count']}`",
        f"- TP/FN/FP/TN: `{summary['true_positive']}/{summary['false_negative']}/{summary['false_positive']}/{summary['true_negative']}`",
        f"- Include bulk/string lowering: `{summary['include_bulk']}`",
        "",
        "| Case | Expected | Checks | Bulk | Patched | Return | Report | Outcome |",
        "| --- | --- | ---: | ---: | --- | ---: | --- | --- |",
    ]
    for row in summary["cases"]:
        returncode = "" if row.get("returncode") is None else str(row["returncode"])
        lines.append(
            "| {case} | {expected} | {checks} | {bulk} | {patched} | {returncode} | {reported} | {outcome} |".format(
                case=row["case"],
                expected="overflow" if row["expected_overflow"] else "safe",
                checks=row.get("check_count", 0),
                bulk=row.get("bulk_check_count", 0),
                patched="yes" if row.get("patched") else "no",
                returncode=returncode,
                reported="yes" if row.get("boasan_reported") else "no",
                outcome=row["outcome"],
            )
        )
    lines.append("")
    return "\n".join(lines)


def run_e9patch_exact_replay_batch(
    *,
    runs_root: str | Path,
    out: str | Path,
    e9tool: str = "e9tool",
    e9compile: str | None = None,
    e9_stdlib: str | None = None,
    e9_options: list[str] | None = None,
    include_bulk: bool = False,
    only: list[str] | None = None,
    timeout: int = 10,
    force: bool = False,
) -> dict[str, Any]:
    root = Path(runs_root)
    output = Path(out)
    output.mkdir(parents=True, exist_ok=True)
    cases: list[dict[str, Any]] = []

    for run_dir in _iter_cases(root, only or []):
        arg = _case_arg(run_dir.name)
        args = [arg] if arg is not None else []
        case_out = output / run_dir.name
        if force and case_out.exists():
            shutil.rmtree(case_out)
        case_out.mkdir(parents=True, exist_ok=True)

        patched = case_out / "native.e9call"
        rules = case_out / "e9patch_call_rules.json"
        helper = case_out / "boasan_e9_checks.c"
        log_path = case_out / "replay.log"
        error: str | None = None
        manifest: dict[str, Any] = {}
        try:
            manifest = write_e9_call_patch_outputs(
                binary=run_dir / "build/native",
                analysis_dir=run_dir / "analysis",
                output_binary=patched,
                rules_out=rules,
                helper_out=helper,
                e9tool=e9tool,
                e9compile=e9compile,
                e9_stdlib=e9_stdlib,
                apply_patch=True,
                extra_options=e9_options or [],
                include_bulk=include_bulk,
            )
        except Exception as exc:  # pragma: no cover - defensive artifact capture
            error = str(exc)

        check_count = int((manifest or {}).get("check_count") or 0)
        bulk_check_count = int((manifest or {}).get("bulk_check_count") or 0)
        total_check_count = int((manifest or {}).get("total_check_count") or (check_count + bulk_check_count))
        applied = bool(((manifest or {}).get("apply_result") or {}).get("applied"))
        compiled = bool(((manifest or {}).get("compile_result") or {}).get("compiled"))
        supported = applied and total_check_count > 0 and patched.exists()
        returncode: int | None = None
        reported = False
        if supported:
            returncode = _run_binary(patched, args, log_path, cwd=run_dir, timeout=timeout)
            log = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
            reported = "BOASan: intra-object overflow" in log

        expected = _expected_overflow(run_dir.name)
        row = {
            "case": run_dir.name,
            "cve": _cve_id(run_dir.name),
            "run_dir": str(run_dir),
            "out_dir": str(case_out),
            "args": args,
            "expected_overflow": expected,
            "compiled": compiled,
            "patched": applied,
            "supported": supported,
            "check_count": check_count,
            "bulk_check_count": bulk_check_count,
            "total_check_count": total_check_count,
            "returncode": returncode,
            "boasan_reported": reported,
            "outcome": _outcome(expected, reported, supported),
            "manifest": str(case_out / "e9patch_call_manifest.json"),
            "log": str(log_path),
            "error": error,
        }
        write_json(case_out / "case_summary.json", row)
        cases.append(row)

    summary = {
        "runs_root": str(root),
        "out": str(output),
        "include_bulk": include_bulk,
        "case_count": len(cases),
        "supported_count": sum(1 for row in cases if row["supported"]),
        "patched_count": sum(1 for row in cases if row["patched"]),
        "compiled_count": sum(1 for row in cases if row["compiled"]),
        "report_count": sum(1 for row in cases if row["boasan_reported"]),
        "true_positive": sum(1 for row in cases if row["outcome"] == "TP"),
        "false_negative": sum(1 for row in cases if row["outcome"] == "FN"),
        "false_positive": sum(1 for row in cases if row["outcome"] == "FP"),
        "true_negative": sum(1 for row in cases if row["outcome"] == "TN"),
        "unsupported_positive": sum(1 for row in cases if row["outcome"] == "UNSUPPORTED_POS"),
        "unsupported_negative": sum(1 for row in cases if row["outcome"] == "UNSUPPORTED_NEG"),
        "cases": cases,
    }
    write_json(output / "e9patch_exact_batch_summary.json", summary)
    (output / "e9patch_exact_batch_summary.md").write_text(render_e9patch_batch_md(summary), encoding="utf-8")
    return summary
