from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .metadata import read_json, write_json


SOURCE_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx"}


@dataclass
class BatchCaseResult:
    id: str
    primary_file: str
    source_files: list[str]
    language: str
    flow_variant: str | None
    sink_apis: list[str]
    status: str
    binary: str | None = None
    analysis_dir: str | None = None
    compile_command: list[str] = field(default_factory=list)
    compile_log: str = ""
    analyze_log: str = ""
    function_count: int = 0
    object_count: int = 0
    field_count: int = 0
    high_confidence_array_field_count: int = 0
    instrumentation_point_count: int = 0
    fatal_check_count: int = 0
    optional_warning_count: int = 0
    point_counts_by_kind: dict[str, int] = field(default_factory=dict)


def _safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "__", value).strip("_")


def _load_manifest(path: Path) -> list[dict[str, Any]]:
    data = read_json(path)
    if not isinstance(data, dict) or not isinstance(data.get("cases"), list):
        raise ValueError(f"{path} does not look like a BOASan Juliet manifest")
    return data["cases"]


def _select_cwe122_cwe805_heap_struct(cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    selected: list[dict[str, Any]] = []
    for case in cases:
        functional = str(case.get("functional_variant", ""))
        if case.get("cwe") != "CWE122":
            continue
        if case.get("object_kind") != "heap":
            continue
        if "CWE805" not in functional:
            continue
        if "struct" not in functional:
            continue
        selected.append(case)
    return selected


def _compiler_for(path: Path, cc: str, cxx: str) -> str:
    return cxx if path.suffix.lower() in {".cc", ".cpp", ".cxx"} else cc


def _has_cxx_source(paths: list[Path]) -> bool:
    return any(path.suffix.lower() in {".cc", ".cpp", ".cxx"} for path in paths)


def _run(cmd: list[str], *, cwd: Path | None = None, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )


def _compile_case(
    case: dict[str, Any],
    juliet_root: Path,
    build_root: Path,
    *,
    cc: str,
    cxx: str,
    timeout: int,
) -> tuple[bool, Path | None, list[str], str]:
    case_id = _safe_name(str(case["id"]))
    case_build = build_root / case_id
    case_build.mkdir(parents=True, exist_ok=True)
    include_dir = juliet_root / "testcasesupport"
    support_files = [
        juliet_root / "testcasesupport" / "io.c",
        juliet_root / "testcasesupport" / "std_thread.c",
    ]
    source_paths = [juliet_root / rel for rel in case.get("source_files", [])]
    all_sources = source_paths + [path for path in support_files if path.exists()]
    objects: list[Path] = []
    logs: list[str] = []

    common_flags = [
        "-O0",
        "-g",
        "-w",
        "-fno-pie",
        "-fno-omit-frame-pointer",
        "-fno-strict-aliasing",
        "-DINCLUDEMAIN",
        "-DOMITGOOD",
        "-I",
        str(include_dir),
    ]

    compile_commands: list[str] = []
    for index, source in enumerate(all_sources):
        if not source.exists() or source.suffix.lower() not in SOURCE_EXTENSIONS:
            continue
        obj = case_build / f"{index}_{_safe_name(source.name)}.o"
        compiler = _compiler_for(source, cc, cxx)
        cmd = [compiler, *common_flags, "-c", str(source), "-o", str(obj)]
        compile_commands.append(" ".join(cmd))
        completed = _run(cmd, timeout=timeout)
        if completed.returncode != 0:
            logs.append(f"$ {' '.join(cmd)}\n{completed.stdout}")
            return False, None, compile_commands, "\n".join(logs)
        logs.append(completed.stdout)
        objects.append(obj)

    if not objects:
        return False, None, compile_commands, "no compilable source files found"

    binary = case_build / case_id
    linker = cxx if _has_cxx_source(source_paths) else cc
    link_cmd = [linker, "-no-pie", "-pthread", *[str(obj) for obj in objects], "-o", str(binary)]
    compile_commands.append(" ".join(link_cmd))
    completed = _run(link_cmd, timeout=timeout)
    if completed.returncode != 0:
        logs.append(f"$ {' '.join(link_cmd)}\n{completed.stdout}")
        return False, None, compile_commands, "\n".join(logs)
    logs.append(completed.stdout)
    return True, binary, compile_commands, "\n".join(logs)


def _analyze_case(
    binary: Path,
    analysis_dir: Path,
    *,
    timeout: int,
) -> tuple[bool, dict[str, Any], str]:
    cmd = [sys.executable, "-m", "boasan.cli", "analyze", str(binary), "--out", str(analysis_dir)]
    env = os.environ.copy()
    completed = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
        env=env,
    )
    if completed.returncode != 0:
        return False, {}, completed.stdout
    report_path = analysis_dir / "report.json"
    if not report_path.exists():
        return False, {}, completed.stdout + "\nmissing report.json"
    return True, read_json(report_path), completed.stdout


def _result_from_report(
    case: dict[str, Any],
    *,
    status: str,
    binary: Path | None = None,
    analysis_dir: Path | None = None,
    compile_command: list[str] | None = None,
    compile_log: str = "",
    analyze_log: str = "",
    report: dict[str, Any] | None = None,
) -> BatchCaseResult:
    report = report or {}
    return BatchCaseResult(
        id=str(case.get("id")),
        primary_file=str(case.get("primary_file")),
        source_files=[str(item) for item in case.get("source_files", [])],
        language=str(case.get("language", "unknown")),
        flow_variant=case.get("flow_variant"),
        sink_apis=[str(item) for item in case.get("sink_apis", [])],
        status=status,
        binary=str(binary) if binary is not None else None,
        analysis_dir=str(analysis_dir) if analysis_dir is not None else None,
        compile_command=compile_command or [],
        compile_log=compile_log[-8000:],
        analyze_log=analyze_log[-8000:],
        function_count=int(report.get("function_count", 0) or 0),
        object_count=int(report.get("recovered_object_count", 0) or 0),
        field_count=int(report.get("recovered_field_count", 0) or 0),
        high_confidence_array_field_count=int(report.get("high_confidence_array_field_count", 0) or 0),
        instrumentation_point_count=int(report.get("instrumentation_point_count", 0) or 0),
        fatal_check_count=int(report.get("fatal_check_count", 0) or 0),
        optional_warning_count=int(report.get("optional_warning_count", 0) or 0),
        point_counts_by_kind={str(k): int(v) for k, v in dict(report.get("point_counts_by_kind", {})).items()},
    )


def _dataclass_to_dict(result: BatchCaseResult) -> dict[str, Any]:
    return result.__dict__.copy()


def _summarize(results: list[BatchCaseResult], selected_count: int) -> dict[str, Any]:
    by_status: dict[str, int] = {}
    by_flow: dict[str, int] = {}
    by_language: dict[str, int] = {}
    by_api: dict[str, int] = {}
    point_counts: dict[str, int] = {}
    for result in results:
        by_status[result.status] = by_status.get(result.status, 0) + 1
        by_flow[str(result.flow_variant)] = by_flow.get(str(result.flow_variant), 0) + 1
        by_language[result.language] = by_language.get(result.language, 0) + 1
        for api in result.sink_apis:
            by_api[api] = by_api.get(api, 0) + 1
        for kind, count in result.point_counts_by_kind.items():
            point_counts[kind] = point_counts.get(kind, 0) + count

    analyzed = [result for result in results if result.status == "analyzed"]
    return {
        "selected_count": selected_count,
        "processed_count": len(results),
        "compiled_count": sum(1 for result in results if result.status in {"analyzed", "analyze_failed"}),
        "analyzed_count": len(analyzed),
        "compile_failed_count": by_status.get("compile_failed", 0),
        "analyze_failed_count": by_status.get("analyze_failed", 0),
        "cases_with_fatal_checks": sum(1 for result in analyzed if result.fatal_check_count > 0),
        "cases_with_instrumentation": sum(1 for result in analyzed if result.instrumentation_point_count > 0),
        "total_fatal_checks": sum(result.fatal_check_count for result in analyzed),
        "total_optional_warnings": sum(result.optional_warning_count for result in analyzed),
        "total_high_confidence_array_fields": sum(result.high_confidence_array_field_count for result in analyzed),
        "total_instrumentation_points": sum(result.instrumentation_point_count for result in analyzed),
        "point_counts_by_kind": dict(sorted(point_counts.items())),
        "by_status": dict(sorted(by_status.items())),
        "by_flow_variant": dict(sorted(by_flow.items())),
        "by_language": dict(sorted(by_language.items())),
        "by_sink_api": dict(sorted(by_api.items())),
    }


def render_summary_md(summary: dict[str, Any], results: list[BatchCaseResult]) -> str:
    lines = [
        "# BOASan Juliet CWE122 CWE805 Struct Heap Batch",
        "",
        "## Summary",
        "",
        f"- Selected cases: `{summary.get('selected_count', 0)}`",
        f"- Processed cases: `{summary.get('processed_count', 0)}`",
        f"- Compiled cases: `{summary.get('compiled_count', 0)}`",
        f"- Analyzed cases: `{summary.get('analyzed_count', 0)}`",
        f"- Compile failures: `{summary.get('compile_failed_count', 0)}`",
        f"- Analyze failures: `{summary.get('analyze_failed_count', 0)}`",
        f"- Cases with fatal checks: `{summary.get('cases_with_fatal_checks', 0)}`",
        f"- Cases with instrumentation: `{summary.get('cases_with_instrumentation', 0)}`",
        f"- Total fatal checks: `{summary.get('total_fatal_checks', 0)}`",
        f"- Total high-confidence array fields: `{summary.get('total_high_confidence_array_fields', 0)}`",
        f"- Total instrumentation points: `{summary.get('total_instrumentation_points', 0)}`",
        "",
        "## Point Counts",
        "",
    ]
    point_counts = summary.get("point_counts_by_kind", {})
    if not point_counts:
        lines.append("No instrumentation points were generated.")
    for kind, count in point_counts.items():
        lines.append(f"- `{kind}`: `{count}`")
    lines.extend(["", "## Status", ""])
    for status, count in summary.get("by_status", {}).items():
        lines.append(f"- `{status}`: `{count}`")
    lines.extend(["", "## Top Fatal Cases", ""])
    fatal_cases = sorted(
        [result for result in results if result.fatal_check_count > 0],
        key=lambda item: (-item.fatal_check_count, item.primary_file),
    )
    if not fatal_cases:
        lines.append("No fatal check cases found.")
    for result in fatal_cases[:30]:
        lines.append(
            f"- `{result.id}` fatal=`{result.fatal_check_count}` "
            f"points=`{result.instrumentation_point_count}` primary=`{result.primary_file}`"
        )
    lines.append("")
    return "\n".join(lines)


def run_batch(
    manifest: str | Path,
    juliet_root: str | Path,
    out_dir: str | Path,
    *,
    limit: int | None = None,
    keep_binaries: bool = False,
    cc: str = "cc",
    cxx: str = "c++",
    compile_timeout: int = 120,
    analyze_timeout: int = 180,
) -> tuple[list[BatchCaseResult], dict[str, Any]]:
    manifest_path = Path(manifest)
    root = Path(juliet_root).resolve()
    output = Path(out_dir)
    build_root = output / "build"
    analysis_root = output / "analysis"
    output.mkdir(parents=True, exist_ok=True)
    build_root.mkdir(parents=True, exist_ok=True)
    analysis_root.mkdir(parents=True, exist_ok=True)

    cases = _select_cwe122_cwe805_heap_struct(_load_manifest(manifest_path))
    selected_count = len(cases)
    if limit is not None:
        cases = cases[:limit]

    results: list[BatchCaseResult] = []
    for index, case in enumerate(cases, start=1):
        print(f"[{index}/{len(cases)}] {case['id']}", flush=True)
        ok, binary, compile_commands, compile_log = _compile_case(
            case,
            root,
            build_root,
            cc=cc,
            cxx=cxx,
            timeout=compile_timeout,
        )
        if not ok or binary is None:
            results.append(
                _result_from_report(
                    case,
                    status="compile_failed",
                    compile_command=compile_commands,
                    compile_log=compile_log,
                )
            )
            continue

        analysis_dir = analysis_root / _safe_name(str(case["id"]))
        ok, report, analyze_log = _analyze_case(binary, analysis_dir, timeout=analyze_timeout)
        if not keep_binaries:
            shutil.rmtree(binary.parent, ignore_errors=True)
        if not ok:
            results.append(
                _result_from_report(
                    case,
                    status="analyze_failed",
                    binary=binary,
                    analysis_dir=analysis_dir,
                    compile_command=compile_commands,
                    compile_log=compile_log,
                    analyze_log=analyze_log,
                )
            )
            continue

        results.append(
            _result_from_report(
                case,
                status="analyzed",
                binary=binary if keep_binaries else None,
                analysis_dir=analysis_dir,
                compile_command=compile_commands,
                analyze_log=analyze_log,
                report=report,
            )
        )

    summary = _summarize(results, selected_count)
    write_json(output / "batch_summary.json", summary)
    with (output / "case_results.jsonl").open("w", encoding="utf-8") as handle:
        for result in results:
            handle.write(json.dumps(_dataclass_to_dict(result), sort_keys=True) + "\n")
    write_json(output / "case_results.json", [_dataclass_to_dict(result) for result in results])
    (output / "summary.md").write_text(render_summary_md(summary, results), encoding="utf-8")
    return results, summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Compile and analyze Juliet CWE122 CWE805 struct heap cases")
    parser.add_argument("--manifest", required=True, help="BOASan curated Juliet manifest.json")
    parser.add_argument("--juliet-root", required=True, help="extracted Juliet C root")
    parser.add_argument("--out", required=True, help="batch output directory")
    parser.add_argument("--limit", type=int, default=None, help="limit processed cases")
    parser.add_argument("--keep-binaries", action="store_true", help="keep compiled binaries and objects")
    parser.add_argument("--cc", default="cc", help="C compiler")
    parser.add_argument("--cxx", default="c++", help="C++ compiler")
    parser.add_argument("--compile-timeout", type=int, default=120)
    parser.add_argument("--analyze-timeout", type=int, default=180)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    _results, summary = run_batch(
        args.manifest,
        args.juliet_root,
        args.out,
        limit=args.limit,
        keep_binaries=args.keep_binaries,
        cc=args.cc,
        cxx=args.cxx,
        compile_timeout=args.compile_timeout,
        analyze_timeout=args.analyze_timeout,
    )
    print(
        "batch complete: "
        f"selected={summary['selected_count']} "
        f"processed={summary['processed_count']} "
        f"analyzed={summary['analyzed_count']} "
        f"compile_failed={summary['compile_failed_count']} "
        f"fatal_cases={summary['cases_with_fatal_checks']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
