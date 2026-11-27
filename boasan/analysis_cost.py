from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .binary_corpus import BinaryCorpusItem, inventory_binary_corpus
from .metadata import read_json, write_json


@dataclass
class AnalysisCostResult:
    id: str
    path: str
    status: str
    elapsed_sec: float | None = None
    max_rss_kb: int | None = None
    returncode: int | None = None
    analysis_dir: str | None = None
    function_count: int = 0
    object_count: int = 0
    field_count: int = 0
    instrumentation_point_count: int = 0
    fatal_check_count: int = 0
    degraded: bool = False
    disasm_truncated: bool = False
    access_object_scope_capped: bool = False
    log_tail: str = ""


def _parse_time_v(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    metrics: dict[str, Any] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        value = value.strip()
        if key == "Maximum resident set size (kbytes)":
            try:
                metrics["max_rss_kb"] = int(value)
            except ValueError:
                pass
        elif key == "Elapsed (wall clock) time (h:mm:ss or m:ss)":
            metrics["time_v_elapsed"] = value
    return metrics


def _report_metrics(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "function_count": int(report.get("function_count", 0) or 0),
        "object_count": int(report.get("recovered_object_count", 0) or 0),
        "field_count": int(report.get("recovered_field_count", 0) or 0),
        "instrumentation_point_count": int(report.get("instrumentation_point_count", 0) or 0),
        "fatal_check_count": int(report.get("fatal_check_count", 0) or 0),
        "degraded": bool(report.get("degraded", False)),
        "disasm_truncated": bool(report.get("disasm_truncated", False)),
        "access_object_scope_capped": bool(report.get("access_object_scope_capped", False)),
    }


def _percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    pos = (len(ordered) - 1) * pct
    lower = int(pos)
    upper = min(lower + 1, len(ordered) - 1)
    frac = pos - lower
    return ordered[lower] * (1.0 - frac) + ordered[upper] * frac


def _summary_stats(values: list[float]) -> dict[str, float | None]:
    if not values:
        return {"min": None, "median": None, "p95": None, "max": None, "mean": None}
    ordered = sorted(values)
    return {
        "min": ordered[0],
        "median": _percentile(ordered, 0.50),
        "p95": _percentile(ordered, 0.95),
        "max": ordered[-1],
        "mean": sum(values) / len(values),
    }


def _analysis_args(
    *,
    compact: bool,
    max_disasm_instructions: int | None,
    max_text_bytes: int | None,
    max_cfg_nodes: int | None,
    max_function_instructions: int | None,
    max_analyzed_instructions: int | None,
    max_access_objects: int | None,
    no_analysis_budget: bool,
) -> list[str]:
    args: list[str] = []
    if compact:
        args.append("--compact")
    if no_analysis_budget:
        args.append("--no-analysis-budget")
        return args
    for flag, value in (
        ("--max-disasm-instructions", max_disasm_instructions),
        ("--max-text-bytes", max_text_bytes),
        ("--max-cfg-nodes", max_cfg_nodes),
        ("--max-function-instructions", max_function_instructions),
        ("--max-analyzed-instructions", max_analyzed_instructions),
        ("--max-access-objects", max_access_objects),
    ):
        if value is not None:
            args.extend([flag, str(value)])
    return args


def run_analysis_cost_batch(
    root: str | Path,
    out_dir: str | Path,
    *,
    limit: int | None = 50,
    timeout: int = 180,
    compact: bool = True,
    require_x86_64: bool = True,
    max_disasm_instructions: int | None = 50000,
    max_text_bytes: int | None = 2_000_000,
    max_cfg_nodes: int | None = 1,
    max_function_instructions: int | None = 20000,
    max_analyzed_instructions: int | None = 250000,
    max_access_objects: int | None = 256,
    no_analysis_budget: bool = False,
) -> tuple[list[BinaryCorpusItem], list[AnalysisCostResult], dict[str, Any]]:
    root_path = Path(root).resolve()
    output = Path(out_dir)
    analysis_root = output / "analysis"
    log_root = output / "logs"
    analysis_root.mkdir(parents=True, exist_ok=True)
    log_root.mkdir(parents=True, exist_ok=True)

    items = inventory_binary_corpus(root_path, require_x86_64=require_x86_64, max_binaries=limit)
    base_args = _analysis_args(
        compact=compact,
        max_disasm_instructions=max_disasm_instructions,
        max_text_bytes=max_text_bytes,
        max_cfg_nodes=max_cfg_nodes,
        max_function_instructions=max_function_instructions,
        max_analyzed_instructions=max_analyzed_instructions,
        max_access_objects=max_access_objects,
        no_analysis_budget=no_analysis_budget,
    )
    time_bin = shutil.which("time")
    if Path("/usr/bin/time").exists():
        time_bin = "/usr/bin/time"

    results: list[AnalysisCostResult] = []
    for index, item in enumerate(items, start=1):
        binary = root_path / item.path
        analysis_dir = analysis_root / item.id
        time_log = log_root / f"{item.id}.time.log"
        analyze_log = log_root / f"{item.id}.analyze.log"
        cmd = [sys.executable, "-m", "boasan.cli", "analyze", str(binary), "--out", str(analysis_dir), *base_args]
        if time_bin:
            cmd = [time_bin, "-v", "-o", str(time_log), *cmd]
        print(f"[{index}/{len(items)}] {item.path}", flush=True)
        start = time.perf_counter()
        try:
            completed = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=timeout,
                check=False,
            )
            elapsed = time.perf_counter() - start
            analyze_log.write_text(completed.stdout, encoding="utf-8")
            time_metrics = _parse_time_v(time_log)
            status = "analyzed" if completed.returncode == 0 and (analysis_dir / "report.json").exists() else "analyze_failed"
            report = read_json(analysis_dir / "report.json") if status == "analyzed" else {}
            metrics = _report_metrics(report)
            result = AnalysisCostResult(
                id=item.id,
                path=item.path,
                status=status,
                elapsed_sec=elapsed,
                max_rss_kb=time_metrics.get("max_rss_kb"),
                returncode=completed.returncode,
                analysis_dir=str(analysis_dir),
                log_tail=completed.stdout[-4000:],
                **metrics,
            )
        except subprocess.TimeoutExpired as exc:
            elapsed = time.perf_counter() - start
            log = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
            analyze_log.write_text(log, encoding="utf-8")
            time_metrics = _parse_time_v(time_log)
            result = AnalysisCostResult(
                id=item.id,
                path=item.path,
                status="timeout",
                elapsed_sec=elapsed,
                max_rss_kb=time_metrics.get("max_rss_kb"),
                analysis_dir=str(analysis_dir),
                log_tail=log[-4000:],
            )
        results.append(result)

    summary = summarize_analysis_cost(items, results)
    write_json(output / "inventory.json", [item.__dict__.copy() for item in items])
    write_json(output / "analysis_cost_summary.json", summary)
    write_json(output / "analysis_cost_results.json", [result.__dict__.copy() for result in results])
    with (output / "analysis_cost_results.jsonl").open("w", encoding="utf-8") as handle:
        for result in results:
            handle.write(json.dumps(result.__dict__.copy(), sort_keys=True) + "\n")
    (output / "analysis_cost_summary.md").write_text(render_analysis_cost_md(summary), encoding="utf-8")
    return items, results, summary


def summarize_analysis_cost(items: list[BinaryCorpusItem], results: list[AnalysisCostResult]) -> dict[str, Any]:
    analyzed = [result for result in results if result.status == "analyzed"]
    elapsed = [float(result.elapsed_sec) for result in analyzed if result.elapsed_sec is not None]
    rss = [float(result.max_rss_kb) for result in analyzed if result.max_rss_kb is not None]
    by_status: dict[str, int] = {}
    for result in results:
        by_status[result.status] = by_status.get(result.status, 0) + 1
    return {
        "inventory_count": len(items),
        "processed_count": len(results),
        "analyzed_count": len(analyzed),
        "failed_count": sum(1 for result in results if result.status != "analyzed"),
        "degraded_count": sum(1 for result in analyzed if result.degraded),
        "disasm_truncated_count": sum(1 for result in analyzed if result.disasm_truncated),
        "access_object_scope_capped_count": sum(1 for result in analyzed if result.access_object_scope_capped),
        "cases_with_instrumentation": sum(1 for result in analyzed if result.instrumentation_point_count > 0),
        "cases_with_fatal_checks": sum(1 for result in analyzed if result.fatal_check_count > 0),
        "total_objects": sum(result.object_count for result in analyzed),
        "total_fields": sum(result.field_count for result in analyzed),
        "total_instrumentation_points": sum(result.instrumentation_point_count for result in analyzed),
        "total_fatal_checks": sum(result.fatal_check_count for result in analyzed),
        "elapsed_sec": _summary_stats(elapsed),
        "max_rss_kb": _summary_stats(rss),
        "by_status": dict(sorted(by_status.items())),
        "sample_failures": [
            {"id": result.id, "path": result.path, "status": result.status, "log_tail": result.log_tail[-1000:]}
            for result in results
            if result.status != "analyzed"
        ][:10],
    }


def _fmt(value: Any, suffix: str = "") -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.3f}{suffix}"
    return f"{value}{suffix}"


def render_analysis_cost_md(summary: dict[str, Any]) -> str:
    elapsed = summary.get("elapsed_sec", {})
    rss = summary.get("max_rss_kb", {})
    lines = [
        "# BOASan Analysis Cost Summary",
        "",
        f"- Inventory binaries: `{summary.get('inventory_count', 0)}`",
        f"- Analyzed binaries: `{summary.get('analyzed_count', 0)}`",
        f"- Failed binaries: `{summary.get('failed_count', 0)}`",
        f"- Degraded analyses: `{summary.get('degraded_count', 0)}`",
        f"- Cases with instrumentation: `{summary.get('cases_with_instrumentation', 0)}`",
        f"- Cases with fatal checks: `{summary.get('cases_with_fatal_checks', 0)}`",
        "",
        "| Metric | Median | P95 | Max | Mean |",
        "| --- | ---: | ---: | ---: | ---: |",
        f"| Elapsed seconds | {_fmt(elapsed.get('median'))} | {_fmt(elapsed.get('p95'))} | {_fmt(elapsed.get('max'))} | {_fmt(elapsed.get('mean'))} |",
        f"| Max RSS MB | {_fmt((rss.get('median') or 0) / 1024 if rss.get('median') is not None else None)} | "
        f"{_fmt((rss.get('p95') or 0) / 1024 if rss.get('p95') is not None else None)} | "
        f"{_fmt((rss.get('max') or 0) / 1024 if rss.get('max') is not None else None)} | "
        f"{_fmt((rss.get('mean') or 0) / 1024 if rss.get('mean') is not None else None)} |",
        "",
    ]
    return "\n".join(lines)
