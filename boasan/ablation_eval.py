from __future__ import annotations

from pathlib import Path
from typing import Any

from .metadata import read_json, write_json


def _load_json(path: str | Path | None, names: tuple[str, ...]) -> dict[str, Any]:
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


def _rate(value: Any) -> str:
    return "n/a" if value is None else f"{float(value):.3f}"


def _metric_row(dataset: str, component: str, block: dict[str, Any], note: str = "") -> dict[str, Any]:
    return {
        "dataset": dataset,
        "component": component,
        "true_positive": int(block.get("true_positive", 0) or 0),
        "false_negative": int(block.get("false_negative", 0) or 0),
        "false_positive": int(block.get("false_positive", 0) or 0),
        "true_negative": int(block.get("true_negative", 0) or 0),
        "recall": block.get("recall"),
        "false_positive_rate": block.get("false_positive_rate"),
        "note": note,
    }


def _metadata_source_counts(results: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for result in results:
        source = str(result.get("boasan_preload_metadata_source") or "none")
        counts[source] = counts.get(source, 0) + 1
    return dict(sorted(counts.items()))


def _true_pattern_rows(true_summary: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    by_pattern = true_summary.get("by_pattern", {})
    if not isinstance(by_pattern, dict):
        return rows
    for tool, patterns in by_pattern.items():
        if not isinstance(patterns, dict):
            continue
        for pattern, block in sorted(patterns.items()):
            if isinstance(block, dict):
                rows.append({
                    "dataset": "true-intraobject",
                    "tool": tool,
                    "pattern": pattern,
                    "true_positive": int(block.get("true_positive", 0) or 0),
                    "false_negative": int(block.get("false_negative", 0) or 0),
                    "false_positive": int(block.get("false_positive", 0) or 0),
                    "true_negative": int(block.get("true_negative", 0) or 0),
                    "recall": block.get("recall"),
                    "false_positive_rate": block.get("false_positive_rate"),
                })
    return rows


def build_ablation_summary(
    *,
    true_experiment: str | Path | None = None,
    cve_run: str | Path | None = None,
    source_available: str | Path | None = None,
    exact_replay: str | Path | None = None,
    benign_runtime: str | Path | None = None,
) -> dict[str, Any]:
    true_summary = _load_json(true_experiment, ("experiment_summary.json",))
    cve_summary = _load_json(cve_run, ("cve_summary.json",))
    cve_results = _load_results(cve_run, "cve_results.json")
    source_summary = _load_json(source_available, ("source_available_summary.json",))
    exact_summary = _load_json(exact_replay, ("exact_replay_summary.json", "replay_summary.json", "summary.json"))
    benign_summary = _load_json(benign_runtime, ("benign_runtime_summary.json", "benign_workload_summary.json"))

    component_rows: list[dict[str, Any]] = []
    if true_summary:
        for component, note in (
            ("asan", "object-boundary compiler baseline"),
            ("boasan_preload", "bulk/string binary metadata backend"),
            ("boasan_trap_patch", "binary trap-patch backend for indexed loads/stores"),
            ("source_oracle", "source-assisted upper bound"),
        ):
            block = true_summary.get(component)
            if isinstance(block, dict):
                component_rows.append(_metric_row("true-intraobject", component, block, note))
    if cve_summary:
        for component, note in (
            ("asan", "object-boundary compiler baseline"),
            ("boasan_preload", "binary preload backend"),
            ("source_oracle", "source-assisted upper bound"),
        ):
            block = cve_summary.get(component)
            if isinstance(block, dict):
                component_rows.append(_metric_row("cve-derived", component, block, note))
    for component in ("boasan", "boasan_preload", "boasan_trap_patch"):
        block = exact_summary.get(component) if isinstance(exact_summary, dict) else None
        if isinstance(block, dict) and "true_positive" in block:
            component_rows.append(_metric_row("exact-cve-replay", component, block, "external exact replay artifact"))
            break

    preload_tp = int(true_summary.get("boasan_preload", {}).get("true_positive", 0) or 0) if true_summary else 0
    trap_tp = int(true_summary.get("boasan_trap_patch", {}).get("true_positive", 0) or 0) if true_summary else 0
    oracle_tp = int(true_summary.get("source_oracle", {}).get("true_positive", 0) or 0) if true_summary else 0
    cve_preload_tp = int(cve_summary.get("boasan_preload", {}).get("true_positive", 0) or 0) if cve_summary else 0
    cve_oracle_tp = int(cve_summary.get("source_oracle", {}).get("true_positive", 0) or 0) if cve_summary else 0

    source_rows = source_summary.get("rows", []) if isinstance(source_summary, dict) else []
    source_gaps = source_summary.get("deltas", []) if isinstance(source_summary, dict) else []

    return {
        "inputs": {
            "true_experiment": str(true_experiment) if true_experiment else None,
            "cve_run": str(cve_run) if cve_run else None,
            "source_available": str(source_available) if source_available else None,
            "exact_replay": str(exact_replay) if exact_replay else None,
            "benign_runtime": str(benign_runtime) if benign_runtime else None,
        },
        "component_rows": component_rows,
        "pattern_rows": _true_pattern_rows(true_summary),
        "incremental": {
            "true_trap_incremental_tp_over_preload": trap_tp - preload_tp,
            "true_binary_gap_to_source_oracle_tp": oracle_tp - trap_tp,
            "cve_binary_gap_to_source_oracle_tp": cve_oracle_tp - cve_preload_tp,
        },
        "metadata_sources": {
            "cve_preload": _metadata_source_counts(cve_results),
        },
        "source_available_rows": source_rows,
        "source_available_deltas": source_gaps,
        "benign_runtime": benign_summary,
    }


def render_ablation_md(summary: dict[str, Any]) -> str:
    lines = [
        "# BOASan Ablation Pack",
        "",
        "## Component Accuracy",
        "",
        "| Dataset | Component | TP | FN | FP | TN | Recall | FPR | Note |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in summary.get("component_rows", []):
        lines.append(
            f"| {row['dataset']} | {row['component']} | {row['true_positive']} | {row['false_negative']} | "
            f"{row['false_positive']} | {row['true_negative']} | {_rate(row.get('recall'))} | "
            f"{_rate(row.get('false_positive_rate'))} | {row.get('note', '')} |"
        )

    inc = summary.get("incremental", {})
    lines.extend([
        "",
        "## Incremental Contributions",
        "",
        f"- True trap incremental TP over preload: `{inc.get('true_trap_incremental_tp_over_preload', 0)}`",
        f"- True binary TP gap to source oracle: `{inc.get('true_binary_gap_to_source_oracle_tp', 0)}`",
        f"- CVE binary TP gap to source oracle: `{inc.get('cve_binary_gap_to_source_oracle_tp', 0)}`",
        "",
        "## True-Intraobject Pattern Breakdown",
        "",
        "| Tool | Pattern | TP | FN | FP | TN | Recall | FPR |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ])
    for row in summary.get("pattern_rows", []):
        lines.append(
            f"| {row['tool']} | {row['pattern']} | {row['true_positive']} | {row['false_negative']} | "
            f"{row['false_positive']} | {row['true_negative']} | {_rate(row.get('recall'))} | "
            f"{_rate(row.get('false_positive_rate'))} |"
        )

    lines.extend([
        "",
        "## Metadata Sources",
        "",
        f"- CVE preload metadata sources: `{summary.get('metadata_sources', {}).get('cve_preload', {})}`",
    ])
    benign = summary.get("benign_runtime") or {}
    if benign:
        lines.extend([
            "",
            "## Benign Runtime",
            "",
            f"- Executed: `{benign.get('executed_count', 0)}`",
            f"- Reports: `{benign.get('boasan_report_count', 0)}`",
            f"- Report rate: `{_rate(benign.get('boasan_report_rate'))}`",
        ])
    lines.append("")
    return "\n".join(lines)


def write_ablation_outputs(summary: dict[str, Any], out_dir: str | Path) -> None:
    output = Path(out_dir)
    output.mkdir(parents=True, exist_ok=True)
    write_json(output / "ablation_summary.json", summary)
    (output / "ablation_summary.md").write_text(render_ablation_md(summary), encoding="utf-8")
