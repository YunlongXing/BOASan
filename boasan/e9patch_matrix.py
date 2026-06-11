from __future__ import annotations

from pathlib import Path
from typing import Any

from .e9patch_batch import run_e9patch_exact_replay_batch
from .metadata import write_json


def _config_name(opt: str, pie: bool, stripped: bool) -> str:
    return f"{opt.lower()}_{'pie' if pie else 'nopie'}_{'stripped' if stripped else 'unstripped'}"


def build_e9patch_matrix_configs(
    *,
    opts: list[str] | None = None,
    pie_values: list[bool] | None = None,
    stripped_values: list[bool] | None = None,
) -> list[str]:
    opts = opts or ["o0", "o1", "o2"]
    pie_values = pie_values if pie_values is not None else [False, True]
    stripped_values = stripped_values if stripped_values is not None else [False, True]
    return [
        _config_name(opt, pie, stripped)
        for opt in opts
        for pie in pie_values
        for stripped in stripped_values
    ]


def _metric(summary: dict[str, Any]) -> dict[str, int]:
    return {
        "cases": int(summary.get("case_count") or 0),
        "supported": int(summary.get("supported_count") or 0),
        "patched": int(summary.get("patched_count") or 0),
        "reports": int(summary.get("report_count") or 0),
        "tp": int(summary.get("true_positive") or 0),
        "fn": int(summary.get("false_negative") or 0),
        "fp": int(summary.get("false_positive") or 0),
        "tn": int(summary.get("true_negative") or 0),
        "unsupported_pos": int(summary.get("unsupported_positive") or 0),
        "unsupported_neg": int(summary.get("unsupported_negative") or 0),
    }


def render_e9patch_matrix_md(matrix: dict[str, Any]) -> str:
    lines = [
        "# E9Patch Backend Robustness Matrix",
        "",
        f"- Runs root: `{matrix['runs_root']}`",
        f"- Include bulk/string lowering: `{matrix['include_bulk']}`",
        f"- Configs requested: `{len(matrix['rows'])}`",
        f"- Total cases: `{matrix['totals']['cases']}`",
        f"- Total supported: `{matrix['totals']['supported']}`",
        "",
        "| Config | Cases | Supported | Patched | TP | FN | FP | TN | Unsupported +/- |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for row in matrix["rows"]:
        lines.append(
            "| {config} | {cases} | {supported} | {patched} | {tp} | {fn} | {fp} | {tn} | {unsupported_pos}/{unsupported_neg} |".format(
                **row
            )
        )
    totals = matrix["totals"]
    lines.extend(
        [
            "| **total** | {cases} | {supported} | {patched} | {tp} | {fn} | {fp} | {tn} | {unsupported_pos}/{unsupported_neg} |".format(
                **totals
            ),
            "",
            "## Notes",
            "",
            "- `Unsupported` means BOASan did not lower a concrete E9Patch call-helper check for that case/configuration.",
            "- Unsupported positives are backend coverage misses, not runtime false negatives.",
            "- Patched binaries are produced under each per-config output directory.",
            "",
        ]
    )
    return "\n".join(lines)


def run_e9patch_backend_matrix(
    *,
    runs_root: str | Path,
    out: str | Path,
    configs: list[str] | None = None,
    e9tool: str = "e9tool",
    e9compile: str | None = None,
    e9_stdlib: str | None = None,
    e9_options: list[str] | None = None,
    include_bulk: bool = True,
    timeout: int = 10,
    force: bool = False,
) -> dict[str, Any]:
    root = Path(runs_root)
    output = Path(out)
    output.mkdir(parents=True, exist_ok=True)
    configs = configs or build_e9patch_matrix_configs()

    rows: list[dict[str, Any]] = []
    summaries: dict[str, dict[str, Any]] = {}
    for config in configs:
        config_root = root / config
        if not config_root.exists():
            row = {
                "config": config,
                "cases": 0,
                "supported": 0,
                "patched": 0,
                "reports": 0,
                "tp": 0,
                "fn": 0,
                "fp": 0,
                "tn": 0,
                "unsupported_pos": 0,
                "unsupported_neg": 0,
                "missing": True,
            }
            rows.append(row)
            continue
        summary = run_e9patch_exact_replay_batch(
            runs_root=config_root,
            out=output / config,
            e9tool=e9tool,
            e9compile=e9compile,
            e9_stdlib=e9_stdlib,
            e9_options=e9_options or [],
            include_bulk=include_bulk,
            timeout=timeout,
            force=force,
        )
        summaries[config] = summary
        row = {"config": config, **_metric(summary), "missing": False}
        rows.append(row)

    totals = {
        "cases": sum(row["cases"] for row in rows),
        "supported": sum(row["supported"] for row in rows),
        "patched": sum(row["patched"] for row in rows),
        "reports": sum(row["reports"] for row in rows),
        "tp": sum(row["tp"] for row in rows),
        "fn": sum(row["fn"] for row in rows),
        "fp": sum(row["fp"] for row in rows),
        "tn": sum(row["tn"] for row in rows),
        "unsupported_pos": sum(row["unsupported_pos"] for row in rows),
        "unsupported_neg": sum(row["unsupported_neg"] for row in rows),
    }
    matrix = {
        "runs_root": str(root),
        "out": str(output),
        "include_bulk": include_bulk,
        "configs": configs,
        "rows": rows,
        "totals": totals,
        "summaries": {
            config: {
                "path": str(output / config / "e9patch_exact_batch_summary.json"),
                "case_count": summary.get("case_count"),
                "supported_count": summary.get("supported_count"),
                "true_positive": summary.get("true_positive"),
                "false_negative": summary.get("false_negative"),
                "false_positive": summary.get("false_positive"),
                "true_negative": summary.get("true_negative"),
            }
            for config, summary in summaries.items()
        },
    }
    write_json(output / "e9patch_backend_matrix_summary.json", matrix)
    (output / "e9patch_backend_matrix_summary.md").write_text(render_e9patch_matrix_md(matrix), encoding="utf-8")
    return matrix
