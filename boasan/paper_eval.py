from __future__ import annotations

import json
import os
import statistics
import subprocess
import time
from pathlib import Path
from typing import Any

from .metadata import read_json, write_json


BOASAN_REPORT = "BOASan: intra-object overflow"


def _metric_block(true_positive: int, false_negative: int, false_positive: int, true_negative: int) -> dict[str, Any]:
    positive_count = true_positive + false_negative
    negative_count = false_positive + true_negative
    return {
        "positive_count": positive_count,
        "negative_count": negative_count,
        "true_positive": true_positive,
        "false_negative": false_negative,
        "false_positive": false_positive,
        "true_negative": true_negative,
        "recall": true_positive / positive_count if positive_count else None,
        "false_positive_rate": false_positive / negative_count if negative_count else None,
    }


def _load_optional_json(path: str | Path | None) -> dict[str, Any]:
    if path is None:
        return {}
    candidate = Path(path)
    if candidate.is_dir():
        for name in ("experiment_summary.json", "cve_summary.json", "batch_summary.json", "benign_runtime_summary.json", "benign_workload_summary.json"):
            nested = candidate / name
            if nested.exists():
                return read_json(nested)
        return {}
    if candidate.exists():
        data = read_json(candidate)
        return data if isinstance(data, dict) else {}
    return {}


def _load_optional_results(path: str | Path | None, filename: str) -> list[dict[str, Any]]:
    if path is None:
        return []
    candidate = Path(path)
    if candidate.is_dir():
        candidate = candidate / filename
    if not candidate.exists():
        return []
    data = read_json(candidate)
    return data if isinstance(data, list) else []


def _load_exact_replay(path: str | Path | None) -> dict[str, Any]:
    if path is None:
        return {}
    candidate = Path(path)
    if candidate.is_dir():
        for name in (
            "exact_replay_summary.json",
            "replay_summary.json",
            "cve_summary.json",
            "paper_eval_summary.json",
            "summary.json",
        ):
            nested = candidate / name
            if nested.exists():
                data = read_json(nested)
                return data if isinstance(data, dict) else {}
        return {}
    if candidate.exists():
        data = read_json(candidate)
        return data if isinstance(data, dict) else {}
    return {}


def _load_e9_diagnosis(path: str | Path | None) -> dict[str, Any]:
    if path is None:
        return {}
    candidate = Path(path)
    if candidate.is_dir():
        for name in ("e9patch_diagnosis_summary.json", "diagnosis_summary.json", "summary.json"):
            nested = candidate / name
            if nested.exists():
                data = read_json(nested)
                return data if isinstance(data, dict) else {}
        return {}
    if candidate.exists():
        data = read_json(candidate)
        return data if isinstance(data, dict) else {}
    return {}


def _combine_metric(blocks: list[dict[str, Any]]) -> dict[str, Any]:
    tp = sum(int(block.get("true_positive", 0) or 0) for block in blocks)
    fn = sum(int(block.get("false_negative", 0) or 0) for block in blocks)
    fp = sum(int(block.get("false_positive", 0) or 0) for block in blocks)
    tn = sum(int(block.get("true_negative", 0) or 0) for block in blocks)
    return _metric_block(tp, fn, fp, tn)


def _format_rate(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def _markdown_table(headers: list[str], rows: list[list[Any]]) -> list[str]:
    if not rows:
        return ["No data."]
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(str(item) for item in row) + " |")
    return lines


def _run_timed(cmd: list[str], *, env: dict[str, str] | None, timeout: int) -> tuple[str, float]:
    start = time.perf_counter()
    try:
        completed = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "timeout", time.perf_counter() - start
    elapsed = time.perf_counter() - start
    if BOASAN_REPORT in completed.stdout:
        return "reported", elapsed
    if completed.returncode == 0:
        return "clean", elapsed
    return "failed", elapsed


def measure_cve_negative_overhead(cve_run_dir: str | Path, *, iterations: int = 7, timeout: int = 20) -> dict[str, Any]:
    root = Path(cve_run_dir)
    results = _load_optional_results(root, "cve_results.json")
    runtime = root / "build" / "libboasan_rt_preload.so"
    if not runtime.exists():
        return {"measured": False, "reason": "missing preload runtime", "cases": []}

    case_rows: list[dict[str, Any]] = []
    for result in results:
        if bool(result.get("expected_bug")):
            continue
        binary = Path(str(result.get("binary") or ""))
        metadata = root / "build" / "preload_metadata" / f"{result.get('id')}.meta"
        if not binary.exists() or not metadata.exists():
            continue
        normal_times: list[float] = []
        preload_times: list[float] = []
        normal_statuses: list[str] = []
        preload_statuses: list[str] = []
        for _ in range(max(1, iterations)):
            status, elapsed = _run_timed([str(binary)], env=os.environ.copy(), timeout=timeout)
            normal_statuses.append(status)
            normal_times.append(elapsed)

            env = os.environ.copy()
            env["LD_PRELOAD"] = str(runtime)
            env["BOASAN_PRELOAD_METADATA"] = str(metadata)
            env["BOASAN_OPTIONS"] = "halt_on_error=1"
            status, elapsed = _run_timed([str(binary)], env=env, timeout=timeout)
            preload_statuses.append(status)
            preload_times.append(elapsed)

        normal_median = statistics.median(normal_times)
        preload_median = statistics.median(preload_times)
        case_rows.append(
            {
                "id": result.get("id"),
                "normal_median_sec": normal_median,
                "preload_median_sec": preload_median,
                "ratio": preload_median / normal_median if normal_median > 0 else None,
                "normal_statuses": normal_statuses,
                "preload_statuses": preload_statuses,
            }
        )

    ratios = [float(row["ratio"]) for row in case_rows if row.get("ratio") is not None]
    return {
        "measured": bool(case_rows),
        "iterations": iterations,
        "case_count": len(case_rows),
        "median_ratio": statistics.median(ratios) if ratios else None,
        "mean_ratio": statistics.mean(ratios) if ratios else None,
        "max_ratio": max(ratios) if ratios else None,
        "cases": case_rows,
    }


def _cve_repro_summary(cve_results: list[dict[str, Any]]) -> dict[str, Any]:
    modes: dict[str, int] = {}
    cves: dict[str, int] = {}
    for result in cve_results:
        modes[str(result.get("mode", "unknown"))] = modes.get(str(result.get("mode", "unknown")), 0) + 1
        cves[str(result.get("cve_id", "unknown"))] = cves.get(str(result.get("cve_id", "unknown")), 0) + 1
    return {
        "case_count": len(cve_results),
        "unique_cve_count": len(cves),
        "by_mode": dict(sorted(modes.items())),
        "by_cve": dict(sorted(cves.items())),
        "exact_repro_case_count": modes.get("exact_repro", 0),
        "derived_harness_case_count": modes.get("derived_harness", 0),
        "negative_control_case_count": modes.get("negative_control", 0),
        "claim_scope": (
            "exact-repro" if modes.get("exact_repro", 0) else "derived-harness"
        ),
    }


def _exact_case_count(exact_replay: dict[str, Any]) -> int:
    if not exact_replay:
        return 0
    cve = exact_replay.get("cve_reproducibility")
    if isinstance(cve, dict):
        return int(cve.get("exact_repro_case_count", 0) or cve.get("case_count", 0) or 0)
    for key in ("exact_repro_case_count", "case_count", "processed_count"):
        if key in exact_replay:
            return int(exact_replay.get(key, 0) or 0)
    for key in ("cases", "results"):
        value = exact_replay.get(key)
        if isinstance(value, list):
            return len(value)
    return 0


def _exact_unique_cve_count(exact_replay: dict[str, Any]) -> int:
    if not exact_replay:
        return 0
    cve = exact_replay.get("cve_reproducibility")
    if isinstance(cve, dict):
        return int(cve.get("unique_cve_count", 0) or 0)
    if "unique_cve_count" in exact_replay:
        return int(exact_replay.get("unique_cve_count", 0) or 0)
    values = set()
    for key in ("cases", "results"):
        items = exact_replay.get(key)
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict) and item.get("cve_id"):
                    values.add(str(item["cve_id"]))
    return len(values)


def _merge_cve_repro_summary(cve_results: list[dict[str, Any]], exact_replay: dict[str, Any]) -> dict[str, Any]:
    summary = _cve_repro_summary(cve_results)
    external_exact = _exact_case_count(exact_replay)
    external_unique = _exact_unique_cve_count(exact_replay)
    if external_exact:
        summary["external_exact_replay_case_count"] = external_exact
        summary["external_exact_replay_unique_cve_count"] = external_unique
        summary["exact_repro_case_count"] = max(int(summary.get("exact_repro_case_count", 0) or 0), external_exact)
        summary["unique_cve_count"] = max(int(summary.get("unique_cve_count", 0) or 0), external_unique)
        if summary.get("derived_harness_case_count"):
            summary["claim_scope"] = "exact-repro+derived-harness"
        else:
            summary["claim_scope"] = "exact-repro"
    return summary


def _metadata_source_summary(cve_results: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for result in cve_results:
        source = str(result.get("boasan_preload_metadata_source") or "none")
        counts[source] = counts.get(source, 0) + 1
    return dict(sorted(counts.items()))


def _ablation_from_true(true_summary: dict[str, Any]) -> dict[str, Any]:
    patterns = true_summary.get("by_pattern", {})
    preload = true_summary.get("boasan_preload", {})
    trap = true_summary.get("boasan_trap_patch", {})
    source = true_summary.get("source_oracle", {})
    indexed = patterns.get("boasan_trap_patch", {}).get("indexed", {})
    preload_indexed = patterns.get("boasan_preload", {}).get("indexed", {})
    return {
        "bulk_string_only_preload": preload,
        "indexed_without_trap": preload_indexed,
        "indexed_with_trap": indexed,
        "binary_backend_combined": trap,
        "source_oracle_upper_bound": source,
        "trap_incremental_true_positives": int(trap.get("true_positive", 0) or 0) - int(preload.get("true_positive", 0) or 0),
    }


def _failure_taxonomy(
    true_results: list[dict[str, Any]],
    cve_results: list[dict[str, Any]],
    benign_results: list[dict[str, Any]],
    benign_summary: dict[str, Any],
    benign_runtime_summary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    preload_fn_by_pattern: dict[str, int] = {}
    trap_fn_by_pattern: dict[str, int] = {}
    for result in true_results:
        if not bool(result.get("expected_bug")):
            continue
        pattern = str(result.get("access_pattern") or result.get("operation") or "unknown")
        if not bool(result.get("boasan_preload_reported")):
            preload_fn_by_pattern[pattern] = preload_fn_by_pattern.get(pattern, 0) + 1
        if not bool(result.get("boasan_trap_reported")):
            trap_fn_by_pattern[pattern] = trap_fn_by_pattern.get(pattern, 0) + 1

    cve_metadata_sources = _metadata_source_summary(cve_results)
    cve_preload_fn_by_reason: dict[str, int] = {}
    cve_preload_fn_cases: list[dict[str, Any]] = []
    for result in cve_results:
        if not bool(result.get("expected_bug")):
            continue
        if bool(result.get("boasan_preload_reported")):
            continue
        source = str(result.get("boasan_preload_metadata_source") or "none")
        metadata_entries = int(result.get("boasan_preload_metadata_entries", 0) or 0)
        instrumentation_points = int(result.get("instrumentation_point_count", 0) or 0)
        oracle_reported = bool(result.get("source_oracle_reported"))
        if source == "none" or metadata_entries == 0:
            reason = "missing_binary_metadata"
        elif source != "manifest_fields" and oracle_reported and instrumentation_points <= metadata_entries:
            reason = "binary_field_layout_too_coarse"
        elif oracle_reported:
            reason = "runtime_or_alias_miss"
        else:
            reason = "oracle_unconfirmed"
        cve_preload_fn_by_reason[reason] = cve_preload_fn_by_reason.get(reason, 0) + 1
        cve_preload_fn_cases.append(
            {
                "id": result.get("id"),
                "cve_id": result.get("cve_id"),
                "reason": reason,
                "metadata_source": source,
                "metadata_entries": metadata_entries,
                "instrumentation_point_count": instrumentation_points,
                "source_oracle_reported": oracle_reported,
            }
        )

    analyzed_benign = [item for item in benign_results if item.get("status") == "analyzed"]
    fatal_benign = [item for item in analyzed_benign if int(item.get("fatal_check_count", 0) or 0) > 0]
    nondegraded = [item for item in analyzed_benign if not bool(item.get("degraded"))]
    nondegraded_fatal = [item for item in nondegraded if int(item.get("fatal_check_count", 0) or 0) > 0]
    top_fatal = sorted(
        fatal_benign,
        key=lambda item: int(item.get("fatal_check_count", 0) or 0),
        reverse=True,
    )[:20]
    benign_runtime_summary = benign_runtime_summary or {}
    runtime_reported = benign_runtime_summary.get("reported_cases", [])
    runtime_reported_cases = runtime_reported if isinstance(runtime_reported, list) else []
    return {
        "true_false_negatives": {
            "preload_by_pattern": dict(sorted(preload_fn_by_pattern.items())),
            "trap_by_pattern": dict(sorted(trap_fn_by_pattern.items())),
        },
        "cve_metadata_sources": cve_metadata_sources,
        "cve_manifest_assisted_case_count": cve_metadata_sources.get("manifest_fields", 0),
        "cve_binary_metadata_case_count": sum(
            count for source, count in cve_metadata_sources.items()
            if source not in {"manifest_fields", "none"}
        ),
        "cve_preload_false_negatives": {
            "by_reason": dict(sorted(cve_preload_fn_by_reason.items())),
            "cases": cve_preload_fn_cases,
        },
        "benign_static_proxy": {
            "failed_count": benign_summary.get("failed_count", 0),
            "degraded_count": benign_summary.get("degraded_count", 0),
            "raw_fatal_case_count": len(fatal_benign),
            "nondegraded_fatal_case_count": len(nondegraded_fatal),
            "top_fatal_cases": [
                {
                    "path": item.get("path"),
                    "fatal_check_count": item.get("fatal_check_count", 0),
                    "optional_warning_count": item.get("optional_warning_count", 0),
                    "degraded": bool(item.get("degraded")),
                }
                for item in top_fatal
            ],
        },
        "benign_runtime": {
            "boasan_report_count": benign_runtime_summary.get("boasan_report_count", 0),
            "boasan_report_rate": benign_runtime_summary.get("boasan_report_rate"),
            "preload_timeout_count": benign_runtime_summary.get("preload_timeout_count", 0),
            "reported_by_reason": (
                {"object_size_alias_or_coarse_layout": len(runtime_reported_cases)}
                if runtime_reported_cases
                else {}
            ),
            "reported_cases": runtime_reported_cases[:20],
        },
    }


def _metric_row(dataset: str, tool: str, block: dict[str, Any]) -> dict[str, Any]:
    return {
        "dataset": dataset,
        "tool": tool,
        "tp": int(block.get("true_positive", 0) or 0),
        "fn": int(block.get("false_negative", 0) or 0),
        "fp": int(block.get("false_positive", 0) or 0),
        "tn": int(block.get("true_negative", 0) or 0),
        "recall": block.get("recall"),
        "fpr": block.get("false_positive_rate"),
    }


def _build_paper_tables(
    true_summary: dict[str, Any],
    cve_summary: dict[str, Any],
    benign_static: dict[str, Any],
    benign_runtime: dict[str, Any],
    overhead: dict[str, Any],
    cve_results: list[dict[str, Any]],
    exact_replay: dict[str, Any],
    e9_diagnosis: dict[str, Any],
) -> dict[str, Any]:
    accuracy: list[dict[str, Any]] = []
    for tool in ("asan", "boasan_preload", "boasan_trap_patch", "source_oracle"):
        block = true_summary.get(tool)
        if isinstance(block, dict) and block:
            accuracy.append(_metric_row("true-intraobject", tool, block))
    for tool in ("asan", "boasan_preload", "source_oracle"):
        block = cve_summary.get(tool)
        if isinstance(block, dict) and block:
            accuracy.append(_metric_row("cve-derived", tool, block))
    exact_metric = _extract_exact_metric(exact_replay)
    if exact_metric:
        accuracy.append(_metric_row("exact-cve-replay", "boasan", exact_metric))

    overhead_rows = []
    if overhead.get("measured"):
        overhead_rows.append(
            {
                "backend": str(overhead.get("source") or "preload"),
                "cases": overhead.get("case_count", 0),
                "iterations": overhead.get("iterations", 0),
                "median_ratio": overhead.get("median_ratio"),
                "mean_ratio": overhead.get("mean_ratio"),
                "max_ratio": overhead.get("max_ratio"),
            }
        )
    runtime_overhead = benign_runtime.get("runtime_overhead", {}) if isinstance(benign_runtime, dict) else {}
    if runtime_overhead and overhead.get("source") != "benign_runtime_workload":
        overhead_rows.append(
            {
                "backend": "preload benign workload",
                "cases": runtime_overhead.get("timed_case_count", 0),
                "iterations": 1,
                "median_ratio": runtime_overhead.get("median_ratio"),
                "mean_ratio": runtime_overhead.get("mean_ratio"),
                "max_ratio": runtime_overhead.get("max_ratio"),
            }
        )

    backend_coverage = [
        {
            "track": "true trap patch",
            "count": true_summary.get("total_trap_patches", 0),
            "note": "patched indexed loads/stores",
        },
        {
            "track": "cve metadata source",
            "count": _metadata_source_summary(cve_results),
            "note": "binary metadata vs manifest-assisted fallback",
        },
    ]
    if e9_diagnosis:
        backend_coverage.append(
            {
                "track": "e9patch diagnosis",
                "count": e9_diagnosis.get("by_outcome", {}),
                "note": "static patch matrix outcomes across optimization/PIE/strip configs",
            }
        )

    return {
        "accuracy": accuracy,
        "benign_fp_proxy": [
            {
                "corpus": "benign",
                "analyzed": benign_static.get("analyzed_count", 0),
                "fatal_cases": benign_static.get("cases_with_fatal_checks", 0),
                "fatal_case_rate": benign_static.get("fatal_check_case_rate"),
                "nondegraded_analyzed": benign_static.get("nondegraded_analyzed_count", 0),
                "nondegraded_fatal_cases": benign_static.get("nondegraded_cases_with_fatal_checks", 0),
                "nondegraded_fatal_case_rate": benign_static.get("nondegraded_fatal_check_case_rate"),
            }
        ] if benign_static else [],
        "benign_runtime_fp": [
            {
                "corpus": "benign-runtime",
                "executed": benign_runtime.get("executed_count", 0),
                "with_metadata": benign_runtime.get("with_metadata_count", 0),
                "reports": benign_runtime.get("boasan_report_count", 0),
                "report_rate": benign_runtime.get("boasan_report_rate"),
                "preload_timeouts": benign_runtime.get("preload_timeout_count", 0),
            }
        ] if benign_runtime else [],
        "overhead": overhead_rows,
        "backend_coverage": backend_coverage,
    }


def _extract_exact_metric(exact_replay: dict[str, Any]) -> dict[str, Any]:
    if not exact_replay:
        return {}
    for key in ("boasan", "boasan_preload", "boasan_trap_patch", "runtime"):
        block = exact_replay.get(key)
        if isinstance(block, dict) and "true_positive" in block:
            return block
    if isinstance(exact_replay.get("binary_backend"), dict):
        backend = exact_replay["binary_backend"]
        for key in ("exact_cve_replay", "cve_preload", "true_trap_patch"):
            block = backend.get(key)
            if isinstance(block, dict) and "true_positive" in block:
                return block
    return {}


def build_paper_eval_summary(
    *,
    true_experiment: str | Path | None = None,
    cve_run: str | Path | None = None,
    benign_batch: str | Path | None = None,
    benign_runtime: str | Path | None = None,
    exact_cve_replay: str | Path | None = None,
    e9_diagnosis: str | Path | None = None,
    measure_overhead: bool = False,
    overhead_iterations: int = 7,
) -> dict[str, Any]:
    true_summary = _load_optional_json(true_experiment)
    cve_summary = _load_optional_json(cve_run)
    benign_summary = _load_optional_json(benign_batch)
    benign_runtime_summary = _load_optional_json(benign_runtime)
    cve_results = _load_optional_results(cve_run, "cve_results.json")
    true_results = _load_optional_results(true_experiment, "experiment_results.json")
    benign_results = _load_optional_results(benign_batch, "case_results.json")
    exact_replay = _load_exact_replay(exact_cve_replay)
    e9_diagnosis_summary = _load_e9_diagnosis(e9_diagnosis)

    false_positive_blocks: list[dict[str, Any]] = []
    for summary, tool in (
        (true_summary, "boasan_trap_patch"),
        (cve_summary, "boasan_preload"),
        (cve_summary, "source_oracle"),
    ):
        block = summary.get(tool) if isinstance(summary, dict) else None
        if isinstance(block, dict):
            false_positive_blocks.append(block)

    benign_static = {}
    if benign_summary:
        benign_static = {
            "inventory_count": benign_summary.get("inventory_count", 0),
            "analyzed_count": benign_summary.get("analyzed_count", 0),
            "cases_with_fatal_checks": benign_summary.get("cases_with_fatal_checks", 0),
            "fatal_check_case_rate": (
                benign_summary.get("cases_with_fatal_checks", 0) / benign_summary.get("analyzed_count", 1)
                if benign_summary.get("analyzed_count", 0)
                else None
            ),
            "total_fatal_checks": benign_summary.get("total_fatal_checks", 0),
            "degraded_count": benign_summary.get("degraded_count", 0),
            "nondegraded_analyzed_count": benign_summary.get("nondegraded_analyzed_count", 0),
            "nondegraded_cases_with_fatal_checks": benign_summary.get("nondegraded_cases_with_fatal_checks", 0),
            "nondegraded_fatal_check_case_rate": benign_summary.get("nondegraded_fatal_check_case_rate"),
            "nondegraded_total_fatal_checks": benign_summary.get("nondegraded_total_fatal_checks", 0),
            "claim_scope": "benign corpus is a static FP/scale proxy; degraded analyses are reported separately",
        }

    overhead = {}
    if measure_overhead and cve_run is not None:
        overhead = measure_cve_negative_overhead(cve_run, iterations=overhead_iterations)
    elif isinstance(benign_runtime_summary.get("runtime_overhead"), dict):
        runtime_overhead = benign_runtime_summary["runtime_overhead"]
        overhead = {
            "measured": bool(runtime_overhead.get("timed_case_count")),
            "source": "benign_runtime_workload",
            "case_count": runtime_overhead.get("timed_case_count", 0),
            "iterations": 1,
            "median_ratio": runtime_overhead.get("median_ratio"),
            "mean_ratio": runtime_overhead.get("mean_ratio"),
            "max_ratio": runtime_overhead.get("max_ratio"),
            "min_ratio": runtime_overhead.get("min_ratio"),
        }

    return {
        "inputs": {
            "true_experiment": str(true_experiment) if true_experiment else None,
            "cve_run": str(cve_run) if cve_run else None,
            "benign_batch": str(benign_batch) if benign_batch else None,
            "benign_runtime": str(benign_runtime) if benign_runtime else None,
            "exact_cve_replay": str(exact_cve_replay) if exact_cve_replay else None,
            "e9_diagnosis": str(e9_diagnosis) if e9_diagnosis else None,
        },
        "cve_reproducibility": _merge_cve_repro_summary(cve_results, exact_replay),
        "binary_backend": {
            "true_trap_patch": true_summary.get("boasan_trap_patch", {}),
            "true_preload": true_summary.get("boasan_preload", {}),
            "cve_preload": cve_summary.get("boasan_preload", {}),
            "exact_cve_replay": _extract_exact_metric(exact_replay),
            "source_oracle": {
                "true": true_summary.get("source_oracle", {}),
                "cve": cve_summary.get("source_oracle", {}),
            },
            "total_trap_patches": true_summary.get("total_trap_patches", 0),
            "e9patch_diagnosis": {
                "case_count": e9_diagnosis_summary.get("case_count", 0),
                "by_outcome": e9_diagnosis_summary.get("by_outcome", {}),
                "by_reason": e9_diagnosis_summary.get("by_reason", {}),
                "by_config": e9_diagnosis_summary.get("by_config", {}),
                "by_kind": e9_diagnosis_summary.get("by_kind", {}),
            } if e9_diagnosis_summary else {},
        },
        "false_positive": {
            "aggregate_runtime": _combine_metric(false_positive_blocks),
            "benign_static_proxy": benign_static,
            "benign_runtime": benign_runtime_summary,
        },
        "overhead": overhead,
        "ablation": _ablation_from_true(true_summary) if true_summary else {},
        "failure_taxonomy": _failure_taxonomy(
            true_results,
            cve_results,
            benign_results,
            benign_summary,
            benign_runtime_summary,
        ),
        "paper_tables": _build_paper_tables(
            true_summary,
            cve_summary,
            benign_static,
            benign_runtime_summary,
            overhead,
            cve_results,
            exact_replay,
            e9_diagnosis_summary,
        ),
        "paper_readiness": {
            "has_binary_backend_result": bool(true_summary.get("boasan_trap_patch") or e9_diagnosis_summary),
            "has_large_fp_proxy": bool(
                benign_summary or int(benign_runtime_summary.get("case_count", 0) or 0) >= 1000
            ),
            "has_benign_runtime_fp": bool(benign_runtime_summary),
            "has_runtime_overhead": bool(overhead.get("measured")),
            "has_ablation": bool(true_summary.get("by_pattern") or e9_diagnosis_summary),
            "has_exact_cve_replay": bool(_merge_cve_repro_summary(cve_results, exact_replay).get("exact_repro_case_count")),
            "scope_note": (
                "CVE evidence includes external exact replay when --exact-cve-replay is provided; otherwise it is derived harnesses."
            ),
        },
    }


def render_paper_eval_md(summary: dict[str, Any]) -> str:
    cve = summary.get("cve_reproducibility", {})
    fp = summary.get("false_positive", {}).get("aggregate_runtime", {})
    overhead = summary.get("overhead", {})
    readiness = summary.get("paper_readiness", {})
    lines = [
        "# BOASan Paper Evaluation Pack",
        "",
        "## CVE Reproducibility",
        "",
        f"- Unique CVEs: `{cve.get('unique_cve_count', 0)}`",
        f"- Cases: `{cve.get('case_count', 0)}`",
        f"- Exact repro cases: `{cve.get('exact_repro_case_count', 0)}`",
        f"- Derived harness cases: `{cve.get('derived_harness_case_count', 0)}`",
        f"- Negative controls: `{cve.get('negative_control_case_count', 0)}`",
        f"- Claim scope: `{cve.get('claim_scope', 'unknown')}`",
        "",
        "## Runtime Accuracy",
        "",
        f"- Aggregate TP: `{fp.get('true_positive', 0)}`",
        f"- Aggregate FN: `{fp.get('false_negative', 0)}`",
        f"- Aggregate FP: `{fp.get('false_positive', 0)}`",
        f"- Aggregate TN: `{fp.get('true_negative', 0)}`",
        f"- Aggregate recall: `{_format_rate(fp.get('recall'))}`",
        f"- Aggregate FPR: `{_format_rate(fp.get('false_positive_rate'))}`",
        "",
        "## Binary Backend",
        "",
    ]
    backend = summary.get("binary_backend", {})
    for name in ("true_preload", "true_trap_patch", "cve_preload"):
        block = backend.get(name, {})
        if not block:
            continue
        lines.append(
            f"- `{name}` TP=`{block.get('true_positive', 0)}` FN=`{block.get('false_negative', 0)}` "
            f"FP=`{block.get('false_positive', 0)}` TN=`{block.get('true_negative', 0)}` "
            f"recall=`{_format_rate(block.get('recall'))}` FPR=`{_format_rate(block.get('false_positive_rate'))}`"
        )
    lines.append(f"- Trap patches: `{backend.get('total_trap_patches', 0)}`")
    e9 = backend.get("e9patch_diagnosis", {})
    if e9:
        lines.append(f"- E9Patch diagnosis cases: `{e9.get('case_count', 0)}`")
        lines.append(f"- E9Patch outcomes: `{e9.get('by_outcome', {})}`")
        lines.append(f"- E9Patch reasons: `{e9.get('by_reason', {})}`")

    tables = summary.get("paper_tables", {})
    lines.extend(["", "## Paper Tables", ""])
    accuracy_rows = []
    for row in tables.get("accuracy", []):
        accuracy_rows.append([
            row.get("dataset", ""),
            row.get("tool", ""),
            row.get("tp", 0),
            row.get("fn", 0),
            row.get("fp", 0),
            row.get("tn", 0),
            _format_rate(row.get("recall")),
            _format_rate(row.get("fpr")),
        ])
    lines.extend(_markdown_table(["Dataset", "Tool", "TP", "FN", "FP", "TN", "Recall", "FPR"], accuracy_rows))
    lines.append("")

    benign_rows = []
    for row in tables.get("benign_fp_proxy", []):
        benign_rows.append([
            row.get("corpus", ""),
            row.get("analyzed", 0),
            row.get("fatal_cases", 0),
            _format_rate(row.get("fatal_case_rate")),
            row.get("nondegraded_analyzed", 0),
            row.get("nondegraded_fatal_cases", 0),
            _format_rate(row.get("nondegraded_fatal_case_rate")),
        ])
    lines.extend(_markdown_table(
        ["Corpus", "Analyzed", "Fatal Cases", "Raw Rate", "Non-Degraded", "Non-Degraded Fatal", "Non-Degraded Rate"],
        benign_rows,
    ))
    lines.append("")

    benign_runtime_rows = []
    for row in tables.get("benign_runtime_fp", []):
        benign_runtime_rows.append([
            row.get("corpus", ""),
            row.get("executed", 0),
            row.get("with_metadata", 0),
            row.get("reports", 0),
            _format_rate(row.get("report_rate")),
            row.get("preload_timeouts", 0),
        ])
    lines.extend(_markdown_table(
        ["Corpus", "Executed", "With Metadata", "Reports", "Report Rate", "Preload Timeouts"],
        benign_runtime_rows,
    ))
    lines.append("")

    overhead_rows = []
    for row in tables.get("overhead", []):
        overhead_rows.append([
            row.get("backend", ""),
            row.get("cases", 0),
            row.get("iterations", 0),
            _format_rate(row.get("median_ratio")),
            _format_rate(row.get("mean_ratio")),
            _format_rate(row.get("max_ratio")),
        ])
    lines.extend(_markdown_table(["Backend", "Cases", "Iterations", "Median", "Mean", "Max"], overhead_rows))
    lines.append("")

    coverage_rows = []
    for row in tables.get("backend_coverage", []):
        coverage_rows.append([
            row.get("track", ""),
            row.get("count", 0),
            row.get("note", ""),
        ])
    lines.extend(_markdown_table(["Track", "Count", "Note"], coverage_rows))

    benign = summary.get("false_positive", {}).get("benign_static_proxy", {})
    lines.extend(["", "## Benign FP Proxy", ""])
    if benign:
        lines.extend(
            [
                f"- Benign inventory: `{benign.get('inventory_count', 0)}`",
                f"- Benign analyzed: `{benign.get('analyzed_count', 0)}`",
                f"- Cases with fatal checks: `{benign.get('cases_with_fatal_checks', 0)}`",
                f"- Fatal-check case rate: `{_format_rate(benign.get('fatal_check_case_rate'))}`",
                f"- Non-degraded analyzed: `{benign.get('nondegraded_analyzed_count', 0)}`",
                f"- Non-degraded cases with fatal checks: `{benign.get('nondegraded_cases_with_fatal_checks', 0)}`",
                f"- Non-degraded fatal-check case rate: `{_format_rate(benign.get('nondegraded_fatal_check_case_rate'))}`",
                f"- Degraded analyses: `{benign.get('degraded_count', 0)}`",
            ]
        )
    else:
        lines.append("No benign binary batch was provided.")

    benign_runtime = summary.get("false_positive", {}).get("benign_runtime", {})
    lines.extend(["", "## Benign Runtime FP", ""])
    if benign_runtime:
        lines.extend(
            [
                f"- Executed cases: `{benign_runtime.get('executed_count', 0)}`",
                f"- Cases with metadata: `{benign_runtime.get('with_metadata_count', 0)}`",
                f"- BOASan reports: `{benign_runtime.get('boasan_report_count', 0)}`",
                f"- BOASan report rate: `{_format_rate(benign_runtime.get('boasan_report_rate'))}`",
                f"- Preload timeouts: `{benign_runtime.get('preload_timeout_count', 0)}`",
            ]
        )
    else:
        lines.append("No benign runtime execution batch was provided.")

    lines.extend(["", "## Overhead", ""])
    if overhead.get("measured"):
        lines.extend(
            [
                f"- Source: `{overhead.get('source', 'timed run')}`",
                f"- Cases: `{overhead.get('case_count', 0)}`",
                f"- Iterations: `{overhead.get('iterations', 0)}`",
                f"- Median preload/native ratio: `{_format_rate(overhead.get('median_ratio'))}`",
                f"- Mean preload/native ratio: `{_format_rate(overhead.get('mean_ratio'))}`",
                f"- Max preload/native ratio: `{_format_rate(overhead.get('max_ratio'))}`",
            ]
        )
    else:
        lines.append(f"Not measured. Reason: `{overhead.get('reason', 'not requested')}`")

    lines.extend(["", "## Ablation", ""])
    ablation = summary.get("ablation", {})
    e9 = summary.get("binary_backend", {}).get("e9patch_diagnosis", {})
    if ablation:
        lines.append(f"- Trap incremental true positives: `{ablation.get('trap_incremental_true_positives', 0)}`")
        indexed = ablation.get("indexed_with_trap", {})
        if indexed:
            lines.append(f"- Indexed with trap recall: `{_format_rate(indexed.get('recall'))}`")
    elif e9:
        lines.append(f"- E9Patch matrix cases: `{e9.get('case_count', 0)}`")
        lines.append(f"- E9Patch outcomes by robustness setting: `{e9.get('by_outcome', {})}`")
        lines.append(f"- E9Patch failure reasons: `{e9.get('by_reason', {})}`")
    else:
        lines.append("No true-intraobject summary was provided.")

    taxonomy = summary.get("failure_taxonomy", {})
    lines.extend(["", "## Failure Taxonomy", ""])
    if taxonomy:
        true_fn = taxonomy.get("true_false_negatives", {})
        lines.append(f"- True preload false negatives by pattern: `{true_fn.get('preload_by_pattern', {})}`")
        lines.append(f"- True trap false negatives by pattern: `{true_fn.get('trap_by_pattern', {})}`")
        lines.append(f"- CVE metadata sources: `{taxonomy.get('cve_metadata_sources', {})}`")
        lines.append(f"- CVE manifest-assisted cases: `{taxonomy.get('cve_manifest_assisted_case_count', 0)}`")
        lines.append(f"- CVE binary-metadata cases: `{taxonomy.get('cve_binary_metadata_case_count', 0)}`")
        cve_fn = taxonomy.get("cve_preload_false_negatives", {})
        lines.append(f"- CVE preload false negatives by reason: `{cve_fn.get('by_reason', {})}`")
        benign_tax = taxonomy.get("benign_static_proxy", {})
        lines.append(f"- Benign failed cases: `{benign_tax.get('failed_count', 0)}`")
        lines.append(f"- Benign degraded cases: `{benign_tax.get('degraded_count', 0)}`")
        runtime_tax = taxonomy.get("benign_runtime", {})
        lines.append(f"- Benign runtime reports by reason: `{runtime_tax.get('reported_by_reason', {})}`")
    else:
        lines.append("No taxonomy data was available.")

    lines.extend(["", "## Readiness", ""])
    for key, value in readiness.items():
        lines.append(f"- `{key}`: `{value}`")
    lines.append("")
    return "\n".join(lines)


def write_paper_eval_outputs(summary: dict[str, Any], out_dir: str | Path) -> None:
    output = Path(out_dir)
    output.mkdir(parents=True, exist_ok=True)
    write_json(output / "paper_eval_summary.json", summary)
    (output / "paper_eval_summary.md").write_text(render_paper_eval_md(summary), encoding="utf-8")
