from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .metadata import read_json, write_json


TRIGGER_NAMES = {
    "CRASH_INPUT",
    "validated_bugs",
    "validated.txt",
}
TRIGGER_DIR_NAMES = {
    "inputs",
    "pov",
    "povs",
    "poller",
    "polls",
    "for-release",
    "for-testing",
}


@dataclass
class BinaryCorpusItem:
    id: str
    path: str
    arch: str
    bits: int
    stripped: bool
    size: int
    dataset_hint: str
    trigger_inputs: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class BinaryCorpusResult:
    id: str
    path: str
    status: str
    analysis_dir: str | None = None
    analyze_log: str = ""
    function_count: int = 0
    object_count: int = 0
    field_count: int = 0
    high_confidence_array_field_count: int = 0
    instrumentation_point_count: int = 0
    fatal_check_count: int = 0
    optional_warning_count: int = 0
    point_counts_by_kind: dict[str, int] = field(default_factory=dict)
    degraded: bool = False
    disasm_truncated: bool = False
    access_object_scope_capped: bool = False
    skipped_function_count: int = 0
    skipped_instruction_count: int = 0
    access_object_skipped_count: int = 0
    analyzed_instruction_count: int = 0
    total_instruction_count: int = 0


def _safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "__", value).strip("_")


def _is_elf(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(4) == b"\x7fELF"
    except OSError:
        return False


def _elf_info(path: Path) -> tuple[str, int, bool] | None:
    try:
        from elftools.elf.elffile import ELFFile

        with path.open("rb") as handle:
            elf = ELFFile(handle)
            machine = elf["e_machine"]
            bits = elf.elfclass
            stripped = elf.get_section_by_name(".symtab") is None
            return str(machine), int(bits), bool(stripped)
    except ModuleNotFoundError:
        pass
    except Exception:
        return None

    try:
        with path.open("rb") as handle:
            header = handle.read(20)
        if len(header) < 20 or header[:4] != b"\x7fELF":
            return None
        bits = 64 if header[4] == 2 else 32 if header[4] == 1 else 0
        endian = "little" if header[5] == 1 else "big"
        machine_id = int.from_bytes(header[18:20], endian)
        machine = "EM_X86_64" if machine_id == 62 else f"EM_{machine_id}"
        return machine, bits, True
    except Exception:
        return None


def _dataset_hint(root: Path, path: Path) -> str:
    rel = path.relative_to(root).as_posix().lower()
    if "lava-m" in rel or "/base64/" in rel or "/md5sum/" in rel or "/uniq/" in rel or "/who/" in rel:
        return "lava-m"
    if "cgc" in rel or "challenge" in rel or "/pov" in rel or "/poller" in rel or "/build64" in rel:
        return "cgc"
    return "unknown"


def _nearby_trigger_inputs(root: Path, path: Path, max_items: int = 25) -> list[str]:
    triggers: list[Path] = []
    ancestors = [path.parent, *list(path.parents)[:4]]
    seen_dirs: set[Path] = set()
    for directory in ancestors:
        if directory in seen_dirs or not directory.exists() or root not in (directory, *directory.parents):
            continue
        seen_dirs.add(directory)
        for candidate in directory.iterdir():
            if candidate.is_file() and candidate.name in TRIGGER_NAMES:
                triggers.append(candidate)
            if candidate.is_dir() and candidate.name in TRIGGER_DIR_NAMES:
                for nested in candidate.rglob("*"):
                    if nested.is_file():
                        triggers.append(nested)
                        if len(triggers) >= max_items:
                            break
            if len(triggers) >= max_items:
                break
        if len(triggers) >= max_items:
            break

    rel_parts = path.relative_to(root).parts
    if len(triggers) < max_items and "challenges" in rel_parts:
        challenge_index = rel_parts.index("challenges")
        if challenge_index + 1 < len(rel_parts):
            challenge_name = rel_parts[challenge_index + 1]
            source_challenge = root / "challenges" / challenge_name
            if source_challenge.exists():
                for candidate in sorted(source_challenge.iterdir()):
                    if candidate.is_dir() and (candidate.name.startswith("pov_") or candidate.name == "poller"):
                        for nested in candidate.rglob("*"):
                            if nested.is_file():
                                triggers.append(nested)
                                if len(triggers) >= max_items:
                                    break
                    if len(triggers) >= max_items:
                        break
    return [item.relative_to(root).as_posix() for item in sorted(set(triggers))[:max_items]]


def inventory_binary_corpus(
    root: str | Path,
    *,
    require_x86_64: bool = True,
    max_binaries: int | None = None,
) -> list[BinaryCorpusItem]:
    root_path = Path(root).resolve()
    items: list[BinaryCorpusItem] = []
    for path in sorted(root_path.rglob("*")):
        if not path.is_file() or path.is_symlink() or not os.access(path, os.R_OK):
            continue
        if path.suffix in {".o", ".a", ".so", ".pov"} or "CMakeFiles" in path.parts:
            continue
        if not _is_elf(path):
            continue
        info = _elf_info(path)
        if info is None:
            continue
        arch, bits, stripped = info
        if require_x86_64 and not (arch == "EM_X86_64" and bits == 64):
            continue
        rel = path.relative_to(root_path).as_posix()
        item = BinaryCorpusItem(
            id=_safe_name(rel),
            path=rel,
            arch=arch,
            bits=bits,
            stripped=stripped,
            size=path.stat().st_size,
            dataset_hint=_dataset_hint(root_path, path),
            trigger_inputs=_nearby_trigger_inputs(root_path, path),
        )
        items.append(item)
        if max_binaries is not None and len(items) >= max_binaries:
            break
    return items


def _item_to_dict(item: BinaryCorpusItem) -> dict[str, Any]:
    return item.__dict__.copy()


def _result_to_dict(result: BinaryCorpusResult) -> dict[str, Any]:
    return result.__dict__.copy()


def _run_analyze(
    binary: Path,
    out_dir: Path,
    timeout: int,
    analyze_args: list[str] | None = None,
) -> tuple[bool, dict[str, Any], str]:
    cmd = [sys.executable, "-m", "boasan.cli", "analyze", str(binary), "--out", str(out_dir)]
    cmd.extend(analyze_args or [])
    completed = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )
    if completed.returncode != 0:
        return False, {}, completed.stdout
    report_path = out_dir / "report.json"
    if not report_path.exists():
        return False, {}, completed.stdout + "\nmissing report.json"
    return True, read_json(report_path), completed.stdout


def _result_from_report(item: BinaryCorpusItem, status: str, out_dir: Path, report: dict[str, Any] | None, log: str) -> BinaryCorpusResult:
    report = report or {}
    return BinaryCorpusResult(
        id=item.id,
        path=item.path,
        status=status,
        analysis_dir=str(out_dir),
        analyze_log=log[-8000:],
        function_count=int(report.get("function_count", 0) or 0),
        object_count=int(report.get("recovered_object_count", 0) or 0),
        field_count=int(report.get("recovered_field_count", 0) or 0),
        high_confidence_array_field_count=int(report.get("high_confidence_array_field_count", 0) or 0),
        instrumentation_point_count=int(report.get("instrumentation_point_count", 0) or 0),
        fatal_check_count=int(report.get("fatal_check_count", 0) or 0),
        optional_warning_count=int(report.get("optional_warning_count", 0) or 0),
        point_counts_by_kind={str(k): int(v) for k, v in dict(report.get("point_counts_by_kind", {})).items()},
        degraded=bool(report.get("degraded", False)),
        disasm_truncated=bool(report.get("disasm_truncated", False)),
        access_object_scope_capped=bool(report.get("access_object_scope_capped", False)),
        skipped_function_count=int(report.get("skipped_function_count", 0) or 0),
        skipped_instruction_count=int(report.get("skipped_instruction_count", 0) or 0),
        access_object_skipped_count=int(report.get("access_object_skipped_count", 0) or 0),
        analyzed_instruction_count=int(report.get("analyzed_instruction_count", 0) or 0),
        total_instruction_count=int(report.get("total_instruction_count", 0) or 0),
    )


def _summarize(items: list[BinaryCorpusItem], results: list[BinaryCorpusResult]) -> dict[str, Any]:
    by_status: dict[str, int] = {}
    by_dataset: dict[str, int] = {}
    by_arch: dict[str, int] = {}
    point_counts: dict[str, int] = {}
    item_by_id = {item.id: item for item in items}
    for item in items:
        by_dataset[item.dataset_hint] = by_dataset.get(item.dataset_hint, 0) + 1
        by_arch[f"{item.arch}/{item.bits}"] = by_arch.get(f"{item.arch}/{item.bits}", 0) + 1
    for result in results:
        by_status[result.status] = by_status.get(result.status, 0) + 1
        for kind, count in result.point_counts_by_kind.items():
            point_counts[kind] = point_counts.get(kind, 0) + count
    analyzed = [result for result in results if result.status == "analyzed"]
    nondegraded = [result for result in analyzed if not result.degraded]
    degraded = [result for result in analyzed if result.degraded]
    trigger_count = sum(1 for item in items if item.trigger_inputs)
    return {
        "inventory_count": len(items),
        "processed_count": len(results),
        "analyzed_count": len(analyzed),
        "failed_count": sum(1 for result in results if result.status != "analyzed"),
        "with_trigger_or_pov_inputs": trigger_count,
        "cases_with_instrumentation": sum(1 for result in analyzed if result.instrumentation_point_count > 0),
        "cases_with_fatal_checks": sum(1 for result in analyzed if result.fatal_check_count > 0),
        "nondegraded_analyzed_count": len(nondegraded),
        "degraded_analyzed_count": len(degraded),
        "nondegraded_cases_with_fatal_checks": sum(1 for result in nondegraded if result.fatal_check_count > 0),
        "degraded_cases_with_fatal_checks": sum(1 for result in degraded if result.fatal_check_count > 0),
        "nondegraded_fatal_check_case_rate": (
            sum(1 for result in nondegraded if result.fatal_check_count > 0) / len(nondegraded)
            if nondegraded
            else None
        ),
        "raw_fatal_check_case_rate": (
            sum(1 for result in analyzed if result.fatal_check_count > 0) / len(analyzed)
            if analyzed
            else None
        ),
        "total_functions": sum(result.function_count for result in analyzed),
        "total_objects": sum(result.object_count for result in analyzed),
        "total_fields": sum(result.field_count for result in analyzed),
        "total_high_confidence_array_fields": sum(result.high_confidence_array_field_count for result in analyzed),
        "total_instrumentation_points": sum(result.instrumentation_point_count for result in analyzed),
        "total_fatal_checks": sum(result.fatal_check_count for result in analyzed),
        "nondegraded_total_fatal_checks": sum(result.fatal_check_count for result in nondegraded),
        "degraded_total_fatal_checks": sum(result.fatal_check_count for result in degraded),
        "total_optional_warnings": sum(result.optional_warning_count for result in analyzed),
        "degraded_count": sum(1 for result in analyzed if result.degraded),
        "disasm_truncated_count": sum(1 for result in analyzed if result.disasm_truncated),
        "access_object_scope_capped_count": sum(1 for result in analyzed if result.access_object_scope_capped),
        "total_skipped_functions": sum(result.skipped_function_count for result in analyzed),
        "total_skipped_instructions": sum(result.skipped_instruction_count for result in analyzed),
        "total_access_objects_skipped": sum(result.access_object_skipped_count for result in analyzed),
        "total_analyzed_instructions": sum(result.analyzed_instruction_count for result in analyzed),
        "total_instruction_budget_seen": sum(result.total_instruction_count for result in analyzed),
        "point_counts_by_kind": dict(sorted(point_counts.items())),
        "by_status": dict(sorted(by_status.items())),
        "by_dataset_hint": dict(sorted(by_dataset.items())),
        "by_arch": dict(sorted(by_arch.items())),
        "sample_failures": [
            {"id": result.id, "path": result.path, "status": result.status, "log": result.analyze_log[-1000:]}
            for result in results
            if result.status != "analyzed"
        ][:10],
        "sample_with_triggers": [
            {"id": item.id, "path": item.path, "triggers": item.trigger_inputs[:5]}
            for item in items
            if item.trigger_inputs
        ][:20],
        "analyzed_paths": [item_by_id[result.id].path for result in analyzed if result.id in item_by_id],
    }


def render_summary_md(summary: dict[str, Any], items: list[BinaryCorpusItem], results: list[BinaryCorpusResult]) -> str:
    lines = [
        "# BOASan Binary Corpus Batch",
        "",
        "## Summary",
        "",
        f"- Inventory binaries: `{summary.get('inventory_count', 0)}`",
        f"- Processed binaries: `{summary.get('processed_count', 0)}`",
        f"- Analyzed binaries: `{summary.get('analyzed_count', 0)}`",
        f"- Failed binaries: `{summary.get('failed_count', 0)}`",
        f"- Binaries with trigger/PoV hints: `{summary.get('with_trigger_or_pov_inputs', 0)}`",
        f"- Cases with instrumentation: `{summary.get('cases_with_instrumentation', 0)}`",
        f"- Cases with fatal checks: `{summary.get('cases_with_fatal_checks', 0)}`",
        f"- Raw fatal-check case rate: `{summary.get('raw_fatal_check_case_rate', 0)}`",
        f"- Non-degraded analyzed binaries: `{summary.get('nondegraded_analyzed_count', 0)}`",
        f"- Non-degraded cases with fatal checks: `{summary.get('nondegraded_cases_with_fatal_checks', 0)}`",
        f"- Non-degraded fatal-check case rate: `{summary.get('nondegraded_fatal_check_case_rate', 0)}`",
        f"- Degraded analyses: `{summary.get('degraded_count', 0)}`",
        f"- Truncated disassemblies: `{summary.get('disasm_truncated_count', 0)}`",
        f"- Access-scope capped analyses: `{summary.get('access_object_scope_capped_count', 0)}`",
        f"- Total skipped functions: `{summary.get('total_skipped_functions', 0)}`",
        f"- Total skipped instructions: `{summary.get('total_skipped_instructions', 0)}`",
        f"- Total access objects skipped: `{summary.get('total_access_objects_skipped', 0)}`",
        f"- Total instrumentation points: `{summary.get('total_instrumentation_points', 0)}`",
        f"- Total fatal checks: `{summary.get('total_fatal_checks', 0)}`",
        "",
        "## Point Counts",
        "",
    ]
    if not summary.get("point_counts_by_kind"):
        lines.append("No instrumentation points were generated.")
    for kind, count in summary.get("point_counts_by_kind", {}).items():
        lines.append(f"- `{kind}`: `{count}`")
    lines.extend(["", "## Dataset Hints", ""])
    for hint, count in summary.get("by_dataset_hint", {}).items():
        lines.append(f"- `{hint}`: `{count}`")
    lines.extend(["", "## Failures", ""])
    failures = [result for result in results if result.status != "analyzed"]
    if not failures:
        lines.append("No failures.")
    for result in failures[:20]:
        lines.append(f"- `{result.path}` status=`{result.status}`")
    lines.extend(["", "## Sample Trigger/PoV Inputs", ""])
    if not summary.get("sample_with_triggers"):
        lines.append("No nearby trigger/PoV hints found.")
    for item in summary.get("sample_with_triggers", []):
        lines.append(f"- `{item['path']}` triggers=`{len(item['triggers'])}`")
    lines.append("")
    return "\n".join(lines)


def run_binary_corpus_batch(
    root: str | Path,
    out_dir: str | Path,
    *,
    limit: int | None = None,
    timeout: int = 180,
    require_x86_64: bool = True,
    jobs: int = 1,
    compact: bool = True,
    max_disasm_instructions: int | None = 50000,
    max_text_bytes: int | None = 2_000_000,
    max_cfg_nodes: int | None = 1,
    max_function_instructions: int | None = 20000,
    max_analyzed_instructions: int | None = 250000,
    max_access_objects: int | None = 256,
    no_analysis_budget: bool = False,
) -> tuple[list[BinaryCorpusItem], list[BinaryCorpusResult], dict[str, Any]]:
    root_path = Path(root).resolve()
    output = Path(out_dir)
    analysis_root = output / "analysis"
    output.mkdir(parents=True, exist_ok=True)
    analysis_root.mkdir(parents=True, exist_ok=True)

    items = inventory_binary_corpus(root_path, require_x86_64=require_x86_64, max_binaries=limit)
    analyze_args: list[str] = []
    if compact:
        analyze_args.append("--compact")
    if no_analysis_budget:
        analyze_args.append("--no-analysis-budget")
    else:
        for flag, value in (
            ("--max-disasm-instructions", max_disasm_instructions),
            ("--max-text-bytes", max_text_bytes),
            ("--max-cfg-nodes", max_cfg_nodes),
            ("--max-function-instructions", max_function_instructions),
            ("--max-analyzed-instructions", max_analyzed_instructions),
            ("--max-access-objects", max_access_objects),
        ):
            if value is not None:
                analyze_args.extend([flag, str(value)])

    def analyze_item(index: int, item: BinaryCorpusItem) -> tuple[int, BinaryCorpusResult]:
        binary = root_path / item.path
        analysis_dir = analysis_root / item.id
        try:
            ok, report, log = _run_analyze(binary, analysis_dir, timeout, analyze_args)
        except subprocess.TimeoutExpired as exc:
            log = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
            return index, _result_from_report(item, "timeout", analysis_dir, None, log)
        status = "analyzed" if ok else "analyze_failed"
        return index, _result_from_report(item, status, analysis_dir, report if ok else None, log)

    results_by_index: dict[int, BinaryCorpusResult] = {}
    job_count = max(1, int(jobs or 1))
    if job_count == 1:
        for index, item in enumerate(items, start=1):
            print(f"[{index}/{len(items)}] {item.path}", flush=True)
            result_index, result = analyze_item(index, item)
            results_by_index[result_index] = result
    else:
        with ThreadPoolExecutor(max_workers=job_count) as executor:
            future_to_item = {}
            for index, item in enumerate(items, start=1):
                print(f"[start {index}/{len(items)}] {item.path}", flush=True)
                future = executor.submit(analyze_item, index, item)
                future_to_item[future] = item
            for future in as_completed(future_to_item):
                item = future_to_item[future]
                result_index, result = future.result()
                results_by_index[result_index] = result
                print(
                    f"[done {len(results_by_index)}/{len(items)}] {item.path} status={result.status}",
                    flush=True,
                )

    results = [results_by_index[index] for index in sorted(results_by_index)]

    summary = _summarize(items, results)
    write_json(output / "inventory.json", [_item_to_dict(item) for item in items])
    write_json(output / "batch_summary.json", summary)
    write_json(output / "case_results.json", [_result_to_dict(result) for result in results])
    with (output / "case_results.jsonl").open("w", encoding="utf-8") as handle:
        for result in results:
            handle.write(json.dumps(_result_to_dict(result), sort_keys=True) + "\n")
    (output / "summary.md").write_text(render_summary_md(summary, items, results), encoding="utf-8")
    return items, results, summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run BOASan over an arbitrary binary corpus")
    parser.add_argument("--root", required=True, help="corpus root to scan")
    parser.add_argument("--out", required=True, help="batch output directory")
    parser.add_argument("--limit", type=int, default=None, help="limit binaries")
    parser.add_argument("--timeout", type=int, default=180, help="per-binary analysis timeout")
    parser.add_argument("--jobs", type=int, default=1, help="parallel analyze subprocesses")
    parser.add_argument("--no-compact", action="store_true", help="write full detailed analysis outputs")
    parser.add_argument("--include-non-x86-64", action="store_true", help="inventory non-x86-64 ELF too")
    parser.add_argument("--max-disasm-instructions", type=int, default=50000, help="stop disassembly after this many instructions; <=0 disables")
    parser.add_argument("--max-text-bytes", type=int, default=2_000_000, help="disassemble at most this many .text bytes; <=0 disables")
    parser.add_argument("--max-cfg-nodes", type=int, default=1, help="omit per-function CFGs above this node count; <=0 disables")
    parser.add_argument("--max-function-instructions", type=int, default=20000, help="skip high-cost recovery for large functions; <=0 disables")
    parser.add_argument("--max-analyzed-instructions", type=int, default=250000, help="total analyzed-instruction budget; <=0 disables")
    parser.add_argument("--max-access-objects", type=int, default=256, help="cap objects considered during access recovery; <=0 disables")
    parser.add_argument("--no-analysis-budget", action="store_true", help="disable large-binary analysis budgets")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    _items, _results, summary = run_binary_corpus_batch(
        args.root,
        args.out,
        limit=args.limit,
        timeout=args.timeout,
        require_x86_64=not args.include_non_x86_64,
        jobs=args.jobs,
        compact=not args.no_compact,
        max_disasm_instructions=args.max_disasm_instructions,
        max_text_bytes=args.max_text_bytes,
        max_cfg_nodes=args.max_cfg_nodes,
        max_function_instructions=args.max_function_instructions,
        max_analyzed_instructions=args.max_analyzed_instructions,
        max_access_objects=args.max_access_objects,
        no_analysis_budget=args.no_analysis_budget,
    )
    print(
        "binary corpus batch complete: "
        f"inventory={summary['inventory_count']} "
        f"analyzed={summary['analyzed_count']} "
        f"failed={summary['failed_count']} "
        f"instrumented={summary['cases_with_instrumentation']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
