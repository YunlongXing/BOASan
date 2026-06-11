from __future__ import annotations

from pathlib import Path
from typing import Any

from .metadata import read_json, write_json


def _load_json_dir(path: str | Path | None, names: tuple[str, ...]) -> dict[str, Any]:
    if path is None:
        return {}
    candidate = Path(path)
    if candidate.is_dir():
        for name in names:
            nested = candidate / name
            if nested.exists():
                data = read_json(nested)
                return data if isinstance(data, dict) else {}
        return {}
    if candidate.exists():
        data = read_json(candidate)
        return data if isinstance(data, dict) else {}
    return {}


def _load_results(path: str | Path | None, name: str) -> list[dict[str, Any]]:
    if path is None:
        return []
    candidate = Path(path)
    if candidate.is_dir():
        candidate = candidate / name
    if not candidate.exists():
        return []
    data = read_json(candidate)
    return data if isinstance(data, list) else []


def _metric_row(
    *,
    dataset: str,
    tool: str,
    block: dict[str, Any],
    source_required: bool,
    binary_only: bool,
    runtime_backend: str,
    check_count: int | None,
    note: str,
) -> dict[str, Any]:
    return {
        "dataset": dataset,
        "tool": tool,
        "source_required": source_required,
        "binary_only": binary_only,
        "runtime_backend": runtime_backend,
        "true_positive": int(block.get("true_positive", 0) or 0),
        "false_negative": int(block.get("false_negative", 0) or 0),
        "false_positive": int(block.get("false_positive", 0) or 0),
        "true_negative": int(block.get("true_negative", 0) or 0),
        "recall": block.get("recall"),
        "false_positive_rate": block.get("false_positive_rate"),
        "check_count": check_count,
        "note": note,
    }


def _rate(value: Any) -> str:
    return "n/a" if value is None else f"{float(value):.3f}"


def _source_check_sum(results: list[dict[str, Any]], key: str) -> int:
    return sum(int(result.get(key, 0) or 0) for result in results)


def _dataset_summary(name: str, summary: dict[str, Any], results: list[dict[str, Any]]) -> dict[str, Any]:
    unique_cves = sorted({str(result.get("cve_id")) for result in results if result.get("cve_id")})
    return {
        "name": name,
        "case_count": int(summary.get("case_count", summary.get("processed_count", len(results))) or 0),
        "bug_count": int(summary.get("bug_count", 0) or 0),
        "negative_count": int(summary.get("negative_count", 0) or 0),
        "source_result_count": sum(1 for result in results if result.get("source_oracle_status") not in (None, "not_run")),
        "unique_cve_count": len(unique_cves) if unique_cves else None,
        "unique_cves": unique_cves,
    }


def _best_true_binary_backend(true_summary: dict[str, Any]) -> tuple[str, dict[str, Any], int | None, str]:
    trap = true_summary.get("boasan_trap_patch")
    if isinstance(trap, dict) and trap:
        return (
            "BOASan binary",
            trap,
            int(true_summary.get("total_trap_patches", 0) or 0),
            "binary analysis plus trap-patch backend for indexed loads/stores",
        )
    preload = true_summary.get("boasan_preload")
    if isinstance(preload, dict) and preload:
        return (
            "BOASan binary",
            preload,
            None,
            "binary analysis plus LD_PRELOAD metadata backend",
        )
    return ("BOASan binary", {}, None, "binary-only backend result was not available")


def build_source_available_summary(
    *,
    true_experiment: str | Path | None = None,
    cve_run: str | Path | None = None,
) -> dict[str, Any]:
    true_summary = _load_json_dir(true_experiment, ("experiment_summary.json",))
    cve_summary = _load_json_dir(cve_run, ("cve_summary.json",))
    true_results = _load_results(true_experiment, "experiment_results.json")
    cve_results = _load_results(cve_run, "cve_results.json")

    datasets: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []

    if true_summary:
        datasets.append(_dataset_summary("true-intraobject", true_summary, true_results))
        asan = true_summary.get("asan")
        if isinstance(asan, dict) and asan:
            rows.append(
                _metric_row(
                    dataset="true-intraobject",
                    tool="ASan",
                    block=asan,
                    source_required=True,
                    binary_only=False,
                    runtime_backend="compiler ASan",
                    check_count=None,
                    note="object-boundary source baseline",
                )
            )
        oracle = true_summary.get("source_oracle")
        if isinstance(oracle, dict) and oracle:
            rows.append(
                _metric_row(
                    dataset="true-intraobject",
                    tool="Source-assisted BOASan",
                    block=oracle,
                    source_required=True,
                    binary_only=False,
                    runtime_backend="source instrumentation",
                    check_count=_source_check_sum(true_results, "inserted_source_checks"),
                    note="field-sensitive upper bound with source-level field layout",
                )
            )
        tool, block, checks, note = _best_true_binary_backend(true_summary)
        if block:
            rows.append(
                _metric_row(
                    dataset="true-intraobject",
                    tool=tool,
                    block=block,
                    source_required=False,
                    binary_only=True,
                    runtime_backend="binary instrumentation/runtime",
                    check_count=checks,
                    note=note,
                )
            )

    if cve_summary:
        datasets.append(_dataset_summary("cve-derived", cve_summary, cve_results))
        asan = cve_summary.get("asan")
        if isinstance(asan, dict) and asan:
            rows.append(
                _metric_row(
                    dataset="cve-derived",
                    tool="ASan",
                    block=asan,
                    source_required=True,
                    binary_only=False,
                    runtime_backend="compiler ASan",
                    check_count=None,
                    note="object-boundary source baseline",
                )
            )
        oracle = cve_summary.get("source_oracle")
        if isinstance(oracle, dict) and oracle:
            rows.append(
                _metric_row(
                    dataset="cve-derived",
                    tool="Source-assisted BOASan",
                    block=oracle,
                    source_required=True,
                    binary_only=False,
                    runtime_backend="source instrumentation",
                    check_count=_source_check_sum(cve_results, "source_oracle_checks"),
                    note="field-sensitive upper bound with source-level field layout",
                )
            )
        preload = cve_summary.get("boasan_preload")
        if isinstance(preload, dict) and preload:
            rows.append(
                _metric_row(
                    dataset="cve-derived",
                    tool="BOASan binary",
                    block=preload,
                    source_required=False,
                    binary_only=True,
                    runtime_backend="LD_PRELOAD metadata",
                    check_count=_source_check_sum(cve_results, "boasan_preload_metadata_entries"),
                    note="binary-recovered field metadata and preload checks",
                )
            )

    deltas = []
    for dataset in sorted({row["dataset"] for row in rows}):
        by_tool = {row["tool"]: row for row in rows if row["dataset"] == dataset}
        asan = by_tool.get("ASan")
        oracle = by_tool.get("Source-assisted BOASan")
        binary = by_tool.get("BOASan binary")
        if asan and oracle:
            deltas.append(
                {
                    "dataset": dataset,
                    "source_oracle_tp_gain_over_asan": oracle["true_positive"] - asan["true_positive"],
                    "source_oracle_recall_gain_over_asan": (
                        None
                        if asan["recall"] is None or oracle["recall"] is None
                        else float(oracle["recall"]) - float(asan["recall"])
                    ),
                    "binary_tp_gap_to_source_oracle": (
                        None if binary is None else oracle["true_positive"] - binary["true_positive"]
                    ),
                    "binary_recall_gap_to_source_oracle": (
                        None
                        if binary is None or binary["recall"] is None or oracle["recall"] is None
                        else float(oracle["recall"]) - float(binary["recall"])
                    ),
                }
            )

    return {
        "inputs": {
            "true_experiment": str(true_experiment) if true_experiment else None,
            "cve_run": str(cve_run) if cve_run else None,
        },
        "claim_scope": (
            "Source-available baselines require source and are not binary-only. "
            "Source-assisted BOASan is an upper-bound field-sensitive baseline; "
            "ASan is the standard object-boundary source baseline."
        ),
        "datasets": datasets,
        "rows": rows,
        "deltas": deltas,
    }


def render_source_available_md(summary: dict[str, Any]) -> str:
    lines = [
        "# BOASan Source-Available Comparison",
        "",
        summary.get("claim_scope", ""),
        "",
        "## Datasets",
        "",
        "| Dataset | Cases | Bugs | Negatives | Source Runs | Unique CVEs |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for dataset in summary.get("datasets", []):
        unique = dataset.get("unique_cve_count")
        lines.append(
            f"| {dataset['name']} | {dataset['case_count']} | {dataset['bug_count']} | "
            f"{dataset['negative_count']} | {dataset['source_result_count']} | "
            f"{'n/a' if unique is None else unique} |"
        )

    lines.extend(
        [
            "",
            "## Runtime Comparison",
            "",
            "| Dataset | Tool | Source Required | Binary Only | TP | FN | FP | TN | Recall | FPR | Checks | Note |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for row in summary.get("rows", []):
        checks = row.get("check_count")
        lines.append(
            f"| {row['dataset']} | {row['tool']} | {row['source_required']} | {row['binary_only']} | "
            f"{row['true_positive']} | {row['false_negative']} | {row['false_positive']} | "
            f"{row['true_negative']} | {_rate(row.get('recall'))} | {_rate(row.get('false_positive_rate'))} | "
            f"{'n/a' if checks is None else checks} | {row['note']} |"
        )

    lines.extend(
        [
            "",
            "## Deltas",
            "",
            "| Dataset | Oracle TP Gain vs ASan | Oracle Recall Gain vs ASan | Binary TP Gap to Oracle | Binary Recall Gap to Oracle |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for delta in summary.get("deltas", []):
        lines.append(
            f"| {delta['dataset']} | {delta['source_oracle_tp_gain_over_asan']} | "
            f"{_rate(delta.get('source_oracle_recall_gain_over_asan'))} | "
            f"{'n/a' if delta.get('binary_tp_gap_to_source_oracle') is None else delta['binary_tp_gap_to_source_oracle']} | "
            f"{_rate(delta.get('binary_recall_gap_to_source_oracle'))} |"
        )
    lines.append("")
    return "\n".join(lines)


def write_source_available_outputs(summary: dict[str, Any], out_dir: str | Path) -> None:
    output = Path(out_dir)
    output.mkdir(parents=True, exist_ok=True)
    write_json(output / "source_available_summary.json", summary)
    (output / "source_available_summary.md").write_text(render_source_available_md(summary), encoding="utf-8")
