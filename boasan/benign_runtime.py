from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .backends.preload_metadata_backend import generate_preload_metadata
from .metadata import read_json, write_json


BOASAN_REPORT = "BOASan: intra-object overflow"
BOASAN_STATS_RE = re.compile(
    r"BOASan: stats field_checks=(?P<field_checks>\d+) "
    r"field_reports=(?P<field_reports>\d+) live_objects=(?P<live_objects>\d+)"
)


@dataclass
class BenignRuntimeResult:
    id: str
    path: str
    status: str
    metadata_entries: int = 0
    native_status: str | None = None
    preload_status: str | None = None
    boasan_reported: bool = False
    native_returncode: int | None = None
    preload_returncode: int | None = None
    native_elapsed_sec: float | None = None
    preload_elapsed_sec: float | None = None
    runtime_field_checks: int = 0
    runtime_field_reports: int = 0
    runtime_live_objects: int = 0
    analysis_dir: str | None = None
    metadata_path: str | None = None
    log: str = ""


def _run_command(cmd: list[str], *, env: dict[str, str] | None, timeout: int) -> tuple[str, int | None, float, str]:
    start = time.perf_counter()
    try:
        completed = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed = time.perf_counter() - start
        output = exc.stdout if isinstance(exc.stdout, str) else ""
        return "timeout", None, elapsed, output[-8000:]
    elapsed = time.perf_counter() - start
    output = completed.stdout or ""
    if BOASAN_REPORT in output:
        return "boasan_reported", completed.returncode, elapsed, output[-8000:]
    if completed.returncode == 0:
        return "clean", completed.returncode, elapsed, output[-8000:]
    return "nonzero", completed.returncode, elapsed, output[-8000:]


def _parse_boasan_stats(output: str) -> dict[str, int]:
    matches = list(BOASAN_STATS_RE.finditer(output or ""))
    if not matches:
        return {"field_checks": 0, "field_reports": 0, "live_objects": 0}
    match = matches[-1]
    return {
        "field_checks": int(match.group("field_checks")),
        "field_reports": int(match.group("field_reports")),
        "live_objects": int(match.group("live_objects")),
    }


def _select_cases(
    seed_results: list[dict[str, Any]],
    *,
    limit: int | None,
    include_degraded: bool,
    prioritize_static_fatal: bool,
) -> list[dict[str, Any]]:
    candidates = [
        row for row in seed_results
        if row.get("status") == "analyzed" and (include_degraded or not bool(row.get("degraded")))
    ]
    if prioritize_static_fatal:
        candidates.sort(
            key=lambda row: (
                int(row.get("fatal_check_count", 0) or 0) <= 0,
                -int(row.get("fatal_check_count", 0) or 0),
                str(row.get("path") or row.get("id") or ""),
            )
        )
    else:
        candidates.sort(key=lambda row: str(row.get("path") or row.get("id") or ""))
    return candidates[:limit] if limit is not None else candidates


def _summarize(results: list[BenignRuntimeResult], *, selection: dict[str, Any]) -> dict[str, Any]:
    executed = [row for row in results if row.status == "executed"]
    reported = [row for row in executed if row.boasan_reported]
    preload_timeouts = [row for row in executed if row.preload_status == "timeout"]
    native_timeouts = [row for row in executed if row.native_status == "timeout"]
    with_metadata = [row for row in executed if row.metadata_entries > 0]
    static_no_fatal = [row for row in results if row.status == "static_no_fatal_seed"]
    return {
        "selection": selection,
        "case_count": len(results),
        "executed_count": len(executed),
        "static_no_fatal_seed_count": len(static_no_fatal),
        "with_metadata_count": len(with_metadata),
        "runtime_field_check_count": sum(row.runtime_field_checks for row in executed),
        "runtime_field_report_count": sum(row.runtime_field_reports for row in executed),
        "executed_with_runtime_checks_count": sum(1 for row in executed if row.runtime_field_checks > 0),
        "boasan_report_count": len(reported),
        "boasan_report_rate": len(reported) / len(executed) if executed else None,
        "native_timeout_count": len(native_timeouts),
        "preload_timeout_count": len(preload_timeouts),
        "by_status": _count_by(results, "status"),
        "by_native_status": _count_by(executed, "native_status"),
        "by_preload_status": _count_by(executed, "preload_status"),
        "reported_cases": [
            {
                "id": row.id,
                "path": row.path,
                "metadata_entries": row.metadata_entries,
                "preload_status": row.preload_status,
                "log": row.log[-2000:],
            }
            for row in reported[:50]
        ],
    }


def _count_by(rows: list[Any], attr: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in rows:
        value = getattr(row, attr)
        key = str(value if value is not None else "none")
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))


def _result_to_dict(result: BenignRuntimeResult) -> dict[str, Any]:
    return result.__dict__.copy()


def run_benign_runtime_batch(
    *,
    root: str | Path,
    seed_batch: str | Path,
    out_dir: str | Path,
    runtime_library: str | Path,
    limit: int | None = 100,
    analyze_timeout: int = 120,
    run_timeout: int = 5,
    include_degraded: bool = False,
    prioritize_static_fatal: bool = True,
    include_layout_gaps: bool = False,
    skip_zero_fatal_seed: bool = False,
) -> tuple[list[BenignRuntimeResult], dict[str, Any]]:
    root_path = Path(root).resolve()
    seed_path = Path(seed_batch)
    output = Path(out_dir)
    analysis_root = output / "analysis"
    metadata_root = output / "metadata"
    output.mkdir(parents=True, exist_ok=True)
    analysis_root.mkdir(parents=True, exist_ok=True)
    metadata_root.mkdir(parents=True, exist_ok=True)

    runtime = Path(runtime_library).resolve()
    if not runtime.exists():
        raise FileNotFoundError(f"missing runtime library: {runtime}")

    seed_results = read_json(seed_path / "case_results.json")
    if not isinstance(seed_results, list):
        raise ValueError(f"expected list in {seed_path / 'case_results.json'}")
    selected = _select_cases(
        seed_results,
        limit=limit,
        include_degraded=include_degraded,
        prioritize_static_fatal=prioritize_static_fatal,
    )

    results: list[BenignRuntimeResult] = []
    for index, row in enumerate(selected, start=1):
        case_id = str(row.get("id") or row.get("path") or index)
        rel_path = str(row.get("path") or "")
        binary = root_path / rel_path
        analysis_dir = analysis_root / case_id
        metadata_path = metadata_root / f"{case_id}.meta"
        metadata_summary = metadata_root / f"{case_id}.json"
        print(f"[{index}/{len(selected)}] {rel_path}", flush=True)

        if not binary.exists():
            results.append(BenignRuntimeResult(case_id, rel_path, "missing_binary", log=str(binary)))
            continue
        if skip_zero_fatal_seed and int(row.get("fatal_check_count", 0) or 0) <= 0:
            results.append(
                BenignRuntimeResult(
                    case_id,
                    rel_path,
                    "static_no_fatal_seed",
                    metadata_entries=0,
                    native_status="not_run",
                    preload_status="not_run",
                    boasan_reported=False,
                    log="seed fatal_check_count is zero; no fatal runtime metadata would be generated",
                )
            )
            continue

        analyze_cmd = [sys.executable, "-m", "boasan.cli", "analyze", str(binary), "--out", str(analysis_dir)]
        analyze_status, analyze_rc, _elapsed, analyze_log = _run_command(
            analyze_cmd,
            env=os.environ.copy(),
            timeout=analyze_timeout,
        )
        if analyze_status == "timeout":
            results.append(BenignRuntimeResult(case_id, rel_path, "analyze_timeout", analysis_dir=str(analysis_dir), log=analyze_log))
            continue
        if analyze_rc != 0:
            results.append(BenignRuntimeResult(case_id, rel_path, "analyze_failed", analysis_dir=str(analysis_dir), log=analyze_log))
            continue

        metadata_entries = 0
        try:
            metadata = generate_preload_metadata(
                analysis_dir,
                metadata_path,
                metadata_summary,
                require_bulk_string_evidence=True,
                include_layout_gaps=include_layout_gaps,
                allow_field_evidence_entries=False,
            )
            metadata_entries = metadata.entry_count
        except Exception as exc:
            results.append(
                BenignRuntimeResult(
                    case_id,
                    rel_path,
                    "metadata_failed",
                    analysis_dir=str(analysis_dir),
                    log=f"{type(exc).__name__}: {exc}",
                )
            )
            continue

        native_status, native_rc, native_elapsed, native_log = _run_command(
            [str(binary)],
            env=os.environ.copy(),
            timeout=run_timeout,
        )
        env = os.environ.copy()
        env["LD_PRELOAD"] = str(runtime)
        env["BOASAN_PRELOAD_METADATA"] = str(metadata_path)
        env["BOASAN_OPTIONS"] = "halt_on_error=1:stats=1"
        env["BOASAN_STATS"] = "1"
        preload_status, preload_rc, preload_elapsed, preload_log = _run_command(
            [str(binary)],
            env=env,
            timeout=run_timeout,
        )
        runtime_stats = _parse_boasan_stats(preload_log)
        results.append(
            BenignRuntimeResult(
                case_id,
                rel_path,
                "executed",
                metadata_entries=metadata_entries,
                native_status=native_status,
                preload_status=preload_status,
                boasan_reported=preload_status == "boasan_reported",
                native_returncode=native_rc,
                preload_returncode=preload_rc,
                native_elapsed_sec=native_elapsed,
                preload_elapsed_sec=preload_elapsed,
                runtime_field_checks=runtime_stats["field_checks"],
                runtime_field_reports=runtime_stats["field_reports"],
                runtime_live_objects=runtime_stats["live_objects"],
                analysis_dir=str(analysis_dir),
                metadata_path=str(metadata_path),
                log=(preload_log or native_log)[-8000:],
            )
        )

    selection = {
        "seed_batch": str(seed_path),
        "root": str(root_path),
        "limit": limit,
        "include_degraded": include_degraded,
        "prioritize_static_fatal": prioritize_static_fatal,
        "include_layout_gaps": include_layout_gaps,
        "skip_zero_fatal_seed": skip_zero_fatal_seed,
    }
    summary = _summarize(results, selection=selection)
    write_json(output / "benign_runtime_summary.json", summary)
    write_json(output / "benign_runtime_results.json", [_result_to_dict(result) for result in results])
    with (output / "benign_runtime_results.jsonl").open("w", encoding="utf-8") as handle:
        for result in results:
            handle.write(json.dumps(_result_to_dict(result), sort_keys=True) + "\n")
    (output / "summary.md").write_text(render_benign_runtime_md(summary), encoding="utf-8")
    return results, summary


def render_benign_runtime_md(summary: dict[str, Any]) -> str:
    return "\n".join([
        "# BOASan Benign Runtime FP",
        "",
        f"- Cases: `{summary.get('case_count', 0)}`",
        f"- Executed: `{summary.get('executed_count', 0)}`",
        f"- Static no-fatal seed cases: `{summary.get('static_no_fatal_seed_count', 0)}`",
        f"- With metadata: `{summary.get('with_metadata_count', 0)}`",
        f"- Runtime field checks: `{summary.get('runtime_field_check_count', 0)}`",
        f"- Executed cases with runtime checks: `{summary.get('executed_with_runtime_checks_count', 0)}`",
        f"- BOASan reports: `{summary.get('boasan_report_count', 0)}`",
        f"- BOASan report rate: `{summary.get('boasan_report_rate')}`",
        f"- Native timeouts: `{summary.get('native_timeout_count', 0)}`",
        f"- Preload timeouts: `{summary.get('preload_timeout_count', 0)}`",
        f"- Native statuses: `{summary.get('by_native_status', {})}`",
        f"- Preload statuses: `{summary.get('by_preload_status', {})}`",
        "",
    ])
