from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .metadata import read_json, write_json


def _config_parts(config: str) -> tuple[str, bool, bool]:
    parts = config.split("_")
    opt = parts[0] if parts else "unknown"
    pie = "pie" in parts
    stripped = "stripped" in parts
    return opt, pie, stripped


def _case_kind(row: dict[str, Any]) -> str:
    bulk = int(row.get("bulk_check_count") or 0)
    indexed = int(row.get("check_count") or 0)
    if bulk and indexed:
        return "mixed"
    if bulk:
        return "bulk_string"
    if indexed:
        return "indexed"
    name = str(row.get("case") or "")
    if "_len" in name or "cve_2018" in name or "cve_2023_49287" in name or "cve_2024_26889" in name:
        return "bulk_string_expected"
    return "indexed_expected"


def _reason(config: str, row: dict[str, Any], manifest: dict[str, Any]) -> str:
    opt, _pie, stripped = _config_parts(config)
    outcome = str(row.get("outcome") or "")
    total = int(row.get("total_check_count") or 0)
    patched = bool(row.get("patched"))
    compiled = bool(row.get("compiled"))
    error = row.get("error")
    apply_result = manifest.get("apply_result") if isinstance(manifest, dict) else {}
    compile_result = manifest.get("compile_result") if isinstance(manifest, dict) else {}

    if outcome.startswith("UNSUPPORTED"):
        if error:
            return "rule_generation_exception"
        if total == 0:
            if opt in {"o1", "o2", "o3"}:
                return "optimized_no_helper_site"
            if stripped:
                return "stripped_no_helper_site"
            return "no_helper_site"
        if not compiled or (isinstance(compile_result, dict) and compile_result.get("returncode") not in (0, None)):
            return "helper_compile_failed"
        if not patched or (isinstance(apply_result, dict) and apply_result.get("returncode") not in (0, None)):
            return "e9tool_apply_failed"
        return "unsupported_unknown"

    if outcome == "FN":
        if patched and total > 0:
            if stripped:
                return "patched_but_no_report_stripped_runtime_semantics"
            return "patched_but_no_report_runtime_semantics"
        return "supported_false_negative_unknown"
    if outcome == "FP":
        return "patched_false_positive"
    if outcome == "TP":
        return "patched_true_positive"
    if outcome == "TN":
        return "patched_true_negative"
    return "unknown"


def _load_manifest(case_dir: Path) -> dict[str, Any]:
    path = case_dir / "e9patch_call_manifest.json"
    if not path.exists():
        return {}
    data = read_json(path)
    return data if isinstance(data, dict) else {}


def diagnose_e9patch_matrix(matrix_dir: str | Path, out_dir: str | Path | None = None) -> dict[str, Any]:
    root = Path(matrix_dir)
    rows: list[dict[str, Any]] = []
    by_reason: Counter[str] = Counter()
    by_config: dict[str, Counter[str]] = defaultdict(Counter)
    by_kind: dict[str, Counter[str]] = defaultdict(Counter)
    by_outcome: Counter[str] = Counter()

    for case_summary in sorted(root.glob("*/*/case_summary.json")):
        config = case_summary.parent.parent.name
        raw = read_json(case_summary)
        if not isinstance(raw, dict):
            continue
        manifest = _load_manifest(case_summary.parent)
        reason = _reason(config, raw, manifest)
        kind = _case_kind(raw)
        outcome = str(raw.get("outcome") or "unknown")
        row = {
            "config": config,
            "case": raw.get("case"),
            "cve": raw.get("cve"),
            "expected_overflow": bool(raw.get("expected_overflow")),
            "outcome": outcome,
            "kind": kind,
            "reason": reason,
            "check_count": int(raw.get("check_count") or 0),
            "bulk_check_count": int(raw.get("bulk_check_count") or 0),
            "total_check_count": int(raw.get("total_check_count") or 0),
            "compiled": bool(raw.get("compiled")),
            "patched": bool(raw.get("patched")),
            "reported": bool(raw.get("boasan_reported")),
            "returncode": raw.get("returncode"),
        }
        rows.append(row)
        by_reason[reason] += 1
        by_config[config][reason] += 1
        by_kind[kind][reason] += 1
        by_outcome[outcome] += 1

    summary = {
        "matrix_dir": str(root),
        "case_count": len(rows),
        "by_outcome": dict(sorted(by_outcome.items())),
        "by_reason": dict(sorted(by_reason.items())),
        "by_config": {config: dict(sorted(counter.items())) for config, counter in sorted(by_config.items())},
        "by_kind": {kind: dict(sorted(counter.items())) for kind, counter in sorted(by_kind.items())},
        "rows": rows,
    }
    if out_dir is not None:
        write_e9patch_diagnosis(summary, out_dir)
    return summary


def render_e9patch_diagnosis_md(summary: dict[str, Any]) -> str:
    lines = [
        "# E9Patch Backend Diagnosis",
        "",
        f"- Matrix: `{summary.get('matrix_dir')}`",
        f"- Cases: `{summary.get('case_count', 0)}`",
        "",
        "## Outcomes",
        "",
        "| Outcome | Count |",
        "| --- | ---: |",
    ]
    for outcome, count in summary.get("by_outcome", {}).items():
        lines.append(f"| {outcome} | {count} |")
    lines.extend(["", "## Reasons", "", "| Reason | Count |", "| --- | ---: |"])
    for reason, count in summary.get("by_reason", {}).items():
        lines.append(f"| {reason} | {count} |")
    lines.extend(["", "## By Config", "", "| Config | Reason Counts |", "| --- | --- |"])
    for config, counts in summary.get("by_config", {}).items():
        rendered = ", ".join(f"{key}={value}" for key, value in counts.items())
        lines.append(f"| {config} | {rendered} |")
    lines.extend(["", "## By Access Kind", "", "| Kind | Reason Counts |", "| --- | --- |"])
    for kind, counts in summary.get("by_kind", {}).items():
        rendered = ", ".join(f"{key}={value}" for key, value in counts.items())
        lines.append(f"| {kind} | {rendered} |")
    lines.append("")
    return "\n".join(lines)


def write_e9patch_diagnosis(summary: dict[str, Any], out_dir: str | Path) -> None:
    output = Path(out_dir)
    output.mkdir(parents=True, exist_ok=True)
    write_json(output / "e9patch_diagnosis_summary.json", summary)
    (output / "e9patch_diagnosis_summary.md").write_text(render_e9patch_diagnosis_md(summary), encoding="utf-8")
