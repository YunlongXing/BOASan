#!/usr/bin/env python3
from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any


ROOT_DIR = Path(__file__).resolve().parents[1]


@dataclasses.dataclass(frozen=True)
class Case:
    case_id: str
    cve_id: str
    script: str
    argument: str
    expected_bug: bool
    backend: str


@dataclasses.dataclass(frozen=True)
class Config:
    opt: str
    pie: bool
    stripped: bool

    @property
    def name(self) -> str:
        return f"{self.opt.lower()}_{'pie' if self.pie else 'nopie'}_{'stripped' if self.stripped else 'unstripped'}"


CASES = [
    Case("cve_2022_3628_idx15_safe", "CVE-2022-3628", "scripts/run_exact_cve_2022_3628_replay.sh", "15", False, "boasan_trap"),
    Case("cve_2022_3628_idx16_overflow", "CVE-2022-3628", "scripts/run_exact_cve_2022_3628_replay.sh", "16", True, "boasan_trap"),
    Case("cve_2022_3628_idx17_overflow", "CVE-2022-3628", "scripts/run_exact_cve_2022_3628_replay.sh", "17", True, "boasan_trap"),
    Case("cve_2015_1359_charset4_safe", "CVE-2015-1359", "scripts/run_exact_cve_2015_1359_replay.sh", "4", False, "boasan_trap"),
    Case("cve_2015_1359_charset5_overflow", "CVE-2015-1359", "scripts/run_exact_cve_2015_1359_replay.sh", "5", True, "boasan_trap"),
    Case("cve_2018_1160_len4_safe", "CVE-2018-1160", "scripts/run_exact_cve_2018_1160_replay.sh", "4", False, "boasan_preload"),
    Case("cve_2018_1160_len12_overflow", "CVE-2018-1160", "scripts/run_exact_cve_2018_1160_replay.sh", "12", True, "boasan_preload"),
    Case("cve_2023_49287_len63_safe", "CVE-2023-49287", "scripts/run_exact_cve_2023_49287_replay.sh", "63", False, "boasan_preload"),
    Case("cve_2023_49287_len80_overflow", "CVE-2023-49287", "scripts/run_exact_cve_2023_49287_replay.sh", "80", True, "boasan_preload"),
    Case("cve_2024_26889_len7_safe", "CVE-2024-26889", "scripts/run_exact_cve_2024_26889_replay.sh", "7", False, "boasan_preload"),
    Case("cve_2024_26889_len16_overflow", "CVE-2024-26889", "scripts/run_exact_cve_2024_26889_replay.sh", "16", True, "boasan_preload"),
    Case("cve_2022_3602_safe", "CVE-2022-3602", "scripts/run_exact_cve_2022_3602_3786_openssl_replay.sh", "3602-safe", False, "boasan_preload"),
    Case("cve_2022_3602_overflow", "CVE-2022-3602", "scripts/run_exact_cve_2022_3602_3786_openssl_replay.sh", "3602-overflow", True, "boasan_preload"),
    Case("cve_2022_3786_safe", "CVE-2022-3786", "scripts/run_exact_cve_2022_3602_3786_openssl_replay.sh", "3786-safe", False, "boasan_preload"),
    Case("cve_2022_3786_overflow", "CVE-2022-3786", "scripts/run_exact_cve_2022_3602_3786_openssl_replay.sh", "3786-overflow", True, "boasan_preload"),
]


def _bool_values(choice: str) -> list[bool]:
    if choice == "both":
        return [False, True]
    if choice == "yes":
        return [True]
    if choice == "no":
        return [False]
    raise ValueError(choice)


def build_configs(opts: list[str], pie: str, stripped: str) -> list[Config]:
    configs = [
        Config(opt.upper().lstrip("-"), pie_value, stripped_value)
        for opt in opts
        for pie_value in _bool_values(pie)
        for stripped_value in _bool_values(stripped)
    ]
    seen: dict[str, Config] = {}
    for config in configs:
        seen[config.name] = config
    return list(seen.values())


def _read_json(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
    return raw if isinstance(raw, dict) else None


def _outcome(summary: dict[str, Any] | None, key: str) -> dict[str, Any]:
    if not summary:
        return {"status": "missing_summary", "reported": False, "returncode": None}
    raw = summary.get(key)
    if isinstance(raw, dict):
        return raw
    return {"status": "missing_outcome", "reported": False, "returncode": None}


def _run_one(
    *,
    case: Case,
    config: Config,
    out_dir: Path,
    python: str,
    cc: str,
    timeout: int,
    min_field_size: int,
    coalesce_indexed_subfields: bool,
) -> dict[str, Any]:
    work_dir = out_dir / "runs" / config.name / case.case_id
    script = ROOT_DIR / case.script
    env = os.environ.copy()
    env["PYTHON"] = python
    env["CC"] = cc
    env["PYTHONPATH"] = f"{ROOT_DIR}{os.pathsep}{env.get('PYTHONPATH', '')}"
    env["BOASAN_OPT"] = config.opt
    env["BOASAN_PIE"] = "yes" if config.pie else "no"
    env["BOASAN_STRIPPED"] = "yes" if config.stripped else "no"
    env["BOASAN_MIN_FIELD_SIZE"] = str(min_field_size)
    env["BOASAN_COALESCE_INDEXED_SUBFIELDS"] = "yes" if coalesce_indexed_subfields else "no"
    command = ["bash", str(script), str(work_dir), case.argument]
    try:
        completed = subprocess.run(
            command,
            cwd=ROOT_DIR,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
        script_rc: int | None = completed.returncode
        timeout_hit = False
        stdout_tail = completed.stdout[-4000:]
        stderr_tail = completed.stderr[-4000:]
    except subprocess.TimeoutExpired as exc:
        script_rc = None
        timeout_hit = True
        stdout_tail = (exc.stdout or "")[-4000:] if isinstance(exc.stdout, str) else ""
        stderr_tail = (exc.stderr or "")[-4000:] if isinstance(exc.stderr, str) else ""

    summary = _read_json(work_dir / "exact_replay_run_summary.json")
    boasan = _outcome(summary, case.backend)
    asan = _outcome(summary, "asan")
    native = _outcome(summary, "native")
    preload_summary = summary.get("preload_summary.json") if isinstance(summary, dict) else None
    trap_summary = None
    if isinstance(summary, dict):
        trap_summary = summary.get("boasan_trap.json") or summary.get("boasan_trap.meta.json")
    return {
        "case_id": case.case_id,
        "cve_id": case.cve_id,
        "config": config.name,
        "opt": config.opt,
        "pie": config.pie,
        "stripped": config.stripped,
        "argument": case.argument,
        "expected_bug": case.expected_bug,
        "backend": case.backend,
        "script_rc": script_rc,
        "timeout": timeout_hit,
        "work_dir": str(work_dir),
        "metadata_source": summary.get("metadata_source", "unknown") if isinstance(summary, dict) else "missing_summary",
        "preload_entry_count": int(preload_summary.get("entry_count", 0) or 0) if isinstance(preload_summary, dict) else None,
        "trap_patch_count": int(trap_summary.get("patch_count", 0) or 0) if isinstance(trap_summary, dict) else None,
        "native": native,
        "asan": asan,
        "boasan": boasan,
        "stdout_tail": stdout_tail,
        "stderr_tail": stderr_tail,
    }


def _metric(rows: list[dict[str, Any]], outcome_key: str) -> dict[str, Any]:
    positives = [row for row in rows if row["expected_bug"]]
    negatives = [row for row in rows if not row["expected_bug"]]
    tp = sum(1 for row in positives if bool(row[outcome_key].get("reported")))
    fp = sum(1 for row in negatives if bool(row[outcome_key].get("reported")))
    return {
        "positive_count": len(positives),
        "negative_count": len(negatives),
        "true_positive": tp,
        "false_negative": len(positives) - tp,
        "false_positive": fp,
        "true_negative": len(negatives) - fp,
        "recall": tp / len(positives) if positives else None,
        "false_positive_rate": fp / len(negatives) if negatives else None,
    }


def _format_rate(value: Any) -> str:
    return "n/a" if value is None else f"{float(value):.3f}"


def _write_outputs(summary: dict[str, Any], out_dir: Path, title: str, stem: str) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / f"{stem}.json").write_text(json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8")
    lines = [
        f"# {title}",
        "",
        "| Config | Cases | BOASan TP/FN/FP/TN | BOASan Recall | ASan TP/FN/FP/TN | ASan Recall | Binary metadata | Timeouts |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in summary["rows"]:
        boasan = row["boasan"]
        asan = row["asan"]
        lines.append(
            f"| {row['config']} | {row['case_count']} | "
            f"{boasan['true_positive']}/{boasan['false_negative']}/{boasan['false_positive']}/{boasan['true_negative']} | "
            f"{_format_rate(boasan.get('recall'))} | "
            f"{asan['true_positive']}/{asan['false_negative']}/{asan['false_positive']}/{asan['true_negative']} | "
            f"{_format_rate(asan.get('recall'))} | "
            f"{row['binary_metadata_count']}/{row['case_count']} | {row['timeout_count']} |"
        )
    lines.extend(["", "## Cases", "", "| Config | Case | Expected bug | Backend | ASan | BOASan | Metadata | Work dir |", "| --- | --- | --- | --- | --- | --- | --- | --- |"])
    for case in summary["cases"]:
        lines.append(
            f"| {case['config']} | {case['case_id']} | {case['expected_bug']} | {case['backend']} | "
            f"{case['asan'].get('status')} | {case['boasan'].get('status')} | {case['metadata_source']} | `{case['work_dir']}` |"
        )
    lines.append("")
    (out_dir / f"{stem}.md").write_text("\n".join(lines), encoding="utf-8")


def run_matrix(args: argparse.Namespace, *, policies: list[dict[str, Any]]) -> dict[str, Any]:
    out_dir = Path(args.out)
    configs = build_configs(args.opt, args.pie, args.stripped)
    selected_cases = [case for case in CASES if not args.case or case.case_id in set(args.case)]
    all_results: list[dict[str, Any]] = []

    tasks = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as executor:
        for policy in policies:
            policy_name = policy["name"]
            policy_out = out_dir / policy_name if len(policies) > 1 else out_dir
            for config in configs:
                for case in selected_cases:
                    tasks.append(executor.submit(
                        _run_one,
                        case=case,
                        config=config,
                        out_dir=policy_out,
                        python=args.python,
                        cc=args.cc,
                        timeout=args.timeout,
                        min_field_size=policy["min_field_size"],
                        coalesce_indexed_subfields=policy["coalesce_indexed_subfields"],
                    ))
        for future in concurrent.futures.as_completed(tasks):
            all_results.append(future.result())

    rows: list[dict[str, Any]] = []
    for policy in policies:
        policy_results = [
            result for result in all_results
            if Path(result["work_dir"]).parts[-4] == policy["name"] if len(policies) > 1
        ] if len(policies) > 1 else all_results
        if len(policies) > 1 and not policy_results:
            policy_results = [result for result in all_results if f"/{policy['name']}/" in result["work_dir"]]
        for config in configs:
            config_rows = [row for row in policy_results if row["config"] == config.name]
            if not config_rows:
                continue
            rows.append({
                "policy": policy["name"],
                "config": config.name if len(policies) == 1 else f"{policy['name']}:{config.name}",
                "case_count": len(config_rows),
                "boasan": _metric(config_rows, "boasan"),
                "asan": _metric(config_rows, "asan"),
                "binary_metadata_count": sum(1 for row in config_rows if row["metadata_source"] == "binary_recovered_layout"),
                "timeout_count": sum(1 for row in config_rows if row["timeout"]),
            })
    summary = {
        "root_dir": str(ROOT_DIR),
        "policies": policies,
        "configs": [dataclasses.asdict(config) | {"name": config.name} for config in configs],
        "case_count_per_config": len(selected_cases),
        "cases": sorted(all_results, key=lambda item: (item["work_dir"], item["case_id"])),
        "rows": rows,
    }
    return summary


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run exact CVE replay cases across compile configurations.")
    parser.add_argument("--out", required=True)
    parser.add_argument("--opt", action="append", default=None, help="optimization level, repeatable; default O0/O1/O2/O3")
    parser.add_argument("--pie", choices=["yes", "no", "both"], default="both")
    parser.add_argument("--stripped", choices=["yes", "no", "both"], default="both")
    parser.add_argument("--case", action="append", help="limit to a case_id; repeatable")
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--cc", default="cc")
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=240)
    parser.add_argument("--min-field-size", type=int, default=4)
    parser.add_argument("--no-coalesce-indexed-subfields", action="store_true")
    parser.add_argument("--stem", default="exact_replay_matrix_summary")
    args = parser.parse_args(argv)
    args.opt = args.opt or ["O0", "O1", "O2", "O3"]
    return args


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    policy = {
        "name": "full",
        "min_field_size": args.min_field_size,
        "coalesce_indexed_subfields": not args.no_coalesce_indexed_subfields,
    }
    summary = run_matrix(args, policies=[policy])
    _write_outputs(summary, Path(args.out), "BOASan Exact Replay Optimization Matrix", args.stem)
    print(json.dumps({"rows": summary["rows"]}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
