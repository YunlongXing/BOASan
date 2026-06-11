from __future__ import annotations

import os
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .cve_corpus import run_cve_corpus_batch
from .metadata import write_json
from .true_intraobject_experiment import run_true_intraobject_experiment


@dataclass(frozen=True)
class MatrixConfig:
    opt: str
    pie: bool
    stripped: bool

    @property
    def name(self) -> str:
        pie = "pie" if self.pie else "nopie"
        stripped = "stripped" if self.stripped else "unstripped"
        return f"{self.opt.lower()}_{pie}_{stripped}"

    @property
    def extra_flags(self) -> list[str]:
        flags = [f"-{self.opt}"]
        if self.pie:
            flags.extend(["-fPIE", "-pie"])
        else:
            flags.extend(["-fno-pie", "-no-pie"])
        if self.stripped:
            flags.append("-s")
        return flags


def _write_cc_wrapper(path: Path, base_cc: str, extra_flags: list[str]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    quoted_cc = shlex.quote(base_cc)
    quoted_flags = " ".join(shlex.quote(flag) for flag in extra_flags)
    path.write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        "for arg in \"$@\"; do\n"
        "  if [ \"$arg\" = \"-shared\" ]; then\n"
        f"    exec {quoted_cc} \"$@\"\n"
        "  fi\n"
        "done\n"
        f"exec {quoted_cc} \"$@\" {quoted_flags}\n",
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | 0o111)
    return path


def _metric_row(dataset: str, config: MatrixConfig, tool: str, block: dict[str, Any]) -> dict[str, Any]:
    return {
        "dataset": dataset,
        "config": config.name,
        "opt": config.opt,
        "pie": config.pie,
        "stripped": config.stripped,
        "tool": tool,
        "true_positive": int(block.get("true_positive", 0) or 0),
        "false_negative": int(block.get("false_negative", 0) or 0),
        "false_positive": int(block.get("false_positive", 0) or 0),
        "true_negative": int(block.get("true_negative", 0) or 0),
        "recall": block.get("recall"),
        "false_positive_rate": block.get("false_positive_rate"),
    }


def _format_rate(value: Any) -> str:
    return "n/a" if value is None else f"{float(value):.3f}"


def _default_configs() -> list[MatrixConfig]:
    return [
        MatrixConfig("O0", False, False),
        MatrixConfig("O1", False, True),
        MatrixConfig("O2", False, True),
        MatrixConfig("O3", False, True),
        MatrixConfig("O2", True, True),
    ]


def build_matrix_configs(
    *,
    opts: list[str] | None = None,
    pie_values: list[bool] | None = None,
    stripped_values: list[bool] | None = None,
) -> list[MatrixConfig]:
    if opts is None and pie_values is None and stripped_values is None:
        return _default_configs()
    opts = opts or ["O0", "O1", "O2", "O3"]
    pie_values = pie_values if pie_values is not None else [False, True]
    stripped_values = stripped_values if stripped_values is not None else [False, True]
    configs = [MatrixConfig(opt.upper().lstrip("-"), pie, stripped) for opt in opts for pie in pie_values for stripped in stripped_values]
    dedup: dict[str, MatrixConfig] = {}
    for config in configs:
        dedup[config.name] = config
    return list(dedup.values())


def run_optimization_matrix(
    *,
    out_dir: str | Path,
    true_suite: str | Path | None = None,
    cve_manifest: str | Path | None = None,
    configs: list[MatrixConfig] | None = None,
    cc: str = "cc",
    cve_limit: int | None = None,
    compile_timeout: int = 120,
    analyze_timeout: int = 180,
    run_timeout: int = 30,
    clean_build: bool = False,
) -> dict[str, Any]:
    output = Path(out_dir)
    output.mkdir(parents=True, exist_ok=True)
    configs = configs or _default_configs()
    rows: list[dict[str, Any]] = []
    runs: list[dict[str, Any]] = []

    for config in configs:
        wrapper = _write_cc_wrapper(output / "wrappers" / f"cc_{config.name}.sh", cc, config.extra_flags)
        if true_suite is not None:
            run_dir = output / "true" / config.name
            _results, summary = run_true_intraobject_experiment(
                true_suite,
                run_dir,
                cc=str(wrapper),
                compile_timeout=compile_timeout,
                run_timeout=run_timeout,
                keep_build=not clean_build,
            )
            for tool in ("asan", "boasan_preload", "boasan_trap_patch", "source_oracle"):
                block = summary.get(tool)
                if isinstance(block, dict):
                    rows.append(_metric_row("true-intraobject", config, tool, block))
            runs.append({"dataset": "true-intraobject", "config": config.name, "out": str(run_dir), "summary": summary})

        if cve_manifest is not None:
            run_dir = output / "cve" / config.name
            _cases, _results, summary = run_cve_corpus_batch(
                cve_manifest,
                run_dir,
                limit=cve_limit,
                cc=str(wrapper),
                compile_timeout=compile_timeout,
                analyze_timeout=analyze_timeout,
                run_timeout=run_timeout,
                keep_build=not clean_build,
            )
            for tool in ("asan", "boasan_preload", "source_oracle"):
                block = summary.get(tool)
                if isinstance(block, dict):
                    rows.append(_metric_row("cve-derived", config, tool, block))
            runs.append({"dataset": "cve-derived", "config": config.name, "out": str(run_dir), "summary": summary})

    summary = {
        "inputs": {
            "true_suite": str(true_suite) if true_suite else None,
            "cve_manifest": str(cve_manifest) if cve_manifest else None,
            "cc": cc,
            "cve_limit": cve_limit,
        },
        "configs": [
            {"name": config.name, "opt": config.opt, "pie": config.pie, "stripped": config.stripped, "extra_flags": config.extra_flags}
            for config in configs
        ],
        "rows": rows,
        "runs": runs,
    }
    write_matrix_outputs(summary, output)
    return summary


def render_matrix_md(summary: dict[str, Any]) -> str:
    lines = [
        "# BOASan Optimization Matrix",
        "",
        "## Configurations",
        "",
        "| Config | Optimization | PIE | Stripped | Extra flags |",
        "| --- | --- | --- | --- | --- |",
    ]
    for config in summary.get("configs", []):
        lines.append(
            f"| {config['name']} | {config['opt']} | {config['pie']} | {config['stripped']} | "
            f"`{' '.join(config.get('extra_flags', []))}` |"
        )
    lines.extend([
        "",
        "## Metrics",
        "",
        "| Dataset | Config | Tool | TP | FN | FP | TN | Recall | FPR |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ])
    for row in summary.get("rows", []):
        lines.append(
            f"| {row['dataset']} | {row['config']} | {row['tool']} | {row['true_positive']} | "
            f"{row['false_negative']} | {row['false_positive']} | {row['true_negative']} | "
            f"{_format_rate(row.get('recall'))} | {_format_rate(row.get('false_positive_rate'))} |"
        )
    lines.append("")
    return "\n".join(lines)


def write_matrix_outputs(summary: dict[str, Any], out_dir: str | Path) -> None:
    output = Path(out_dir)
    output.mkdir(parents=True, exist_ok=True)
    write_json(output / "optimization_matrix_summary.json", summary)
    (output / "optimization_matrix_summary.md").write_text(render_matrix_md(summary), encoding="utf-8")
