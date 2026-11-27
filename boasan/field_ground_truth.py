from __future__ import annotations

import csv
import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .analysis_options import AnalysisOptions
from .disasm import disassemble_and_recover
from .elf_loader import load_elf
from .field_recovery import recover_field_candidates
from .ir import FieldCandidate, ObjectCandidate
from .metadata import read_json, write_json
from .object_recovery import recover_object_candidates


@dataclass(frozen=True)
class TruthField:
    name: str
    offset: int
    size: int
    kind: str


def _run(cmd: list[str], *, timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )


def _compile_case(
    source: Path,
    binary: Path,
    *,
    cc: str,
    opt: str,
    pie: bool,
    stripped: bool,
    timeout: int,
) -> tuple[bool, list[str], str]:
    binary.parent.mkdir(parents=True, exist_ok=True)
    opt_flag = opt if opt.startswith("-") else f"-{opt}"
    flags = [
        opt_flag,
        "-g",
        "-w",
        "-fno-omit-frame-pointer",
        "-fno-stack-protector",
        "-fno-builtin-memcpy",
        "-fno-builtin-memmove",
        "-fno-builtin-memset",
        "-fno-builtin-strcpy",
        "-fno-builtin-strncpy",
        "-U_FORTIFY_SOURCE",
        "-D_FORTIFY_SOURCE=0",
    ]
    if pie:
        flags.extend(["-fPIE", "-pie"])
    else:
        flags.extend(["-fno-pie", "-no-pie"])
    cmd = [cc, *flags, str(source), "-o", str(binary)]
    try:
        completed = _run(cmd, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        return False, cmd, (exc.stdout or "") + (exc.stderr or "")
    if completed.returncode != 0:
        return False, cmd, completed.stdout
    if stripped:
        strip = shutil.which("strip")
        if strip is None:
            return False, [*cmd, "&&", "strip", str(binary)], "strip is unavailable"
        try:
            strip_completed = _run([strip, str(binary)], timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            return False, [strip, str(binary)], (exc.stdout or "") + (exc.stderr or "")
        if strip_completed.returncode != 0:
            return False, [strip, str(binary)], strip_completed.stdout
    return True, cmd, completed.stdout


def _truth_fields(case: dict[str, Any]) -> list[TruthField]:
    header_offset = int(case.get("field_offset", 0))
    header_size = int(case["field_size"])
    object_size = int(case["object_size"])
    fields = [
        TruthField("header", header_offset, header_size, "array"),
    ]
    flag_size = object_size - (header_offset + header_size)
    if flag_size > 0:
        fields.append(TruthField("flag", header_offset + header_size, flag_size, "scalar"))
    return fields


def _candidate_matches_object(obj: ObjectCandidate, object_size: int) -> bool:
    return obj.kind == "heap" and obj.size == object_size


def _truth_by_offset(fields: list[TruthField]) -> dict[int, TruthField]:
    return {field.offset: field for field in fields}


def _field_on_matched_object(field: FieldCandidate, matched_object_ids: set[str]) -> bool:
    return field.object_id in matched_object_ids


def _safe_div(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return numerator / denominator


def _analyze_binary(binary: Path, options: AnalysisOptions) -> tuple[list[ObjectCandidate], list[FieldCandidate]]:
    image = load_elf(binary)
    instructions, functions = disassemble_and_recover(
        image,
        max_cfg_nodes=options.max_cfg_nodes,
        max_disasm_instructions=options.max_disasm_instructions,
        max_text_bytes=options.max_text_bytes,
    )
    objects = recover_object_candidates(image, instructions, functions)
    fields = recover_field_candidates(image, objects, instructions, functions)
    return objects, fields


def _evaluate_case(
    case: dict[str, Any],
    *,
    objects: list[ObjectCandidate],
    fields: list[FieldCandidate],
) -> dict[str, Any]:
    object_size = int(case["object_size"])
    truth_fields = _truth_fields(case)
    truth_offsets = _truth_by_offset(truth_fields)
    matched_objects = [obj for obj in objects if _candidate_matches_object(obj, object_size)]
    matched_object_ids = {obj.id for obj in matched_objects}
    predicted_heap_objects = [obj for obj in objects if obj.kind == "heap"]
    predicted_fields = [field for field in fields if _field_on_matched_object(field, matched_object_ids)]

    start_tp = 0
    exact_tp = 0
    kind_tp = 0
    array_start_tp = 0
    array_exact_tp = 0
    matched_truth_offsets: set[int] = set()
    matched_exact_offsets: set[int] = set()
    matched_kind_offsets: set[int] = set()

    for field in predicted_fields:
        truth = truth_offsets.get(field.offset)
        if truth is None:
            continue
        start_tp += 1
        matched_truth_offsets.add(truth.offset)
        if truth.kind == "array":
            array_start_tp += 1
        if field.size == truth.size:
            exact_tp += 1
            matched_exact_offsets.add(truth.offset)
            if truth.kind == "array":
                array_exact_tp += 1
        if field.kind == truth.kind:
            kind_tp += 1
            matched_kind_offsets.add(truth.offset)

    truth_array_count = sum(1 for field in truth_fields if field.kind == "array")
    failure_reasons: list[str] = []
    if not matched_objects:
        failure_reasons.append("object_not_recovered")
    if matched_objects and len(matched_truth_offsets) < len(truth_fields):
        missing = sorted(set(truth_offsets) - matched_truth_offsets)
        failure_reasons.append("field_start_missing:" + ",".join(str(item) for item in missing))
    if matched_truth_offsets and len(matched_exact_offsets) < len(matched_truth_offsets):
        wrong = sorted(matched_truth_offsets - matched_exact_offsets)
        failure_reasons.append("field_size_wrong:" + ",".join(str(item) for item in wrong))
    if matched_truth_offsets and len(matched_kind_offsets) < len(matched_truth_offsets):
        wrong = sorted(matched_truth_offsets - matched_kind_offsets)
        failure_reasons.append("field_kind_wrong:" + ",".join(str(item) for item in wrong))
    extra_offsets = sorted({field.offset for field in predicted_fields if field.offset not in truth_offsets})
    if extra_offsets:
        failure_reasons.append("extra_field_offsets:" + ",".join(str(item) for item in extra_offsets))

    return {
        "id": case["id"],
        "operation": case.get("operation"),
        "access_pattern": case.get("access_pattern"),
        "expected_bug": bool(case.get("expected_bug")),
        "object_size": object_size,
        "truth_field_count": len(truth_fields),
        "truth_array_count": truth_array_count,
        "predicted_heap_object_count": len(predicted_heap_objects),
        "matched_object_count": len(matched_objects),
        "object_recovered": bool(matched_objects),
        "predicted_field_count": len(predicted_fields),
        "field_start_tp": start_tp,
        "field_start_truth_recovered": len(matched_truth_offsets),
        "exact_interval_tp": exact_tp,
        "exact_interval_truth_recovered": len(matched_exact_offsets),
        "kind_tp": kind_tp,
        "kind_truth_recovered": len(matched_kind_offsets),
        "array_start_tp": array_start_tp,
        "array_exact_tp": array_exact_tp,
        "truth_fields": [field.__dict__ for field in truth_fields],
        "matched_objects": [obj.id for obj in matched_objects],
        "predicted_fields": [
            {
                "object_id": field.object_id,
                "offset": field.offset,
                "size": field.size,
                "kind": field.kind,
                "confidence": field.confidence,
                "allow_intra_object_check": field.allow_intra_object_check,
            }
            for field in predicted_fields
        ],
        "failure_reasons": failure_reasons,
    }


def _summarize(rows: list[dict[str, Any]], *, config: dict[str, Any], include_by_pattern: bool = True) -> dict[str, Any]:
    compiled_rows = [row for row in rows if row.get("status") == "analyzed"]
    object_pred = sum(int(row["predicted_heap_object_count"]) for row in compiled_rows)
    object_tp = sum(1 for row in compiled_rows if row["object_recovered"])
    truth_objects = len(compiled_rows)
    field_pred = sum(int(row["predicted_field_count"]) for row in compiled_rows)
    truth_fields = sum(int(row["truth_field_count"]) for row in compiled_rows)
    start_tp = sum(int(row["field_start_tp"]) for row in compiled_rows)
    truth_start_recovered = sum(int(row["field_start_truth_recovered"]) for row in compiled_rows)
    exact_tp = sum(int(row["exact_interval_tp"]) for row in compiled_rows)
    exact_truth_recovered = sum(int(row["exact_interval_truth_recovered"]) for row in compiled_rows)
    kind_tp = sum(int(row["kind_tp"]) for row in compiled_rows)
    truth_array = sum(int(row["truth_array_count"]) for row in compiled_rows)
    array_start_tp = sum(int(row["array_start_tp"]) for row in compiled_rows)
    array_exact_tp = sum(int(row["array_exact_tp"]) for row in compiled_rows)
    by_pattern: dict[str, dict[str, Any]] = {}
    if include_by_pattern:
        for pattern in sorted({str(row.get("access_pattern")) for row in compiled_rows}):
            subset = [row for row in compiled_rows if str(row.get("access_pattern")) == pattern]
            by_pattern[pattern] = _summarize(
                subset,
                config={**config, "pattern": pattern},
                include_by_pattern=False,
            )["metrics"]

    failures: dict[str, int] = {}
    for row in compiled_rows:
        for reason in row.get("failure_reasons", []):
            key = str(reason).split(":", 1)[0]
            failures[key] = failures.get(key, 0) + 1

    metrics = {
        "case_count": len(rows),
        "compiled_count": sum(1 for row in rows if row.get("compile_ok")),
        "analyzed_count": len(compiled_rows),
        "compile_failed_count": sum(1 for row in rows if row.get("status") == "compile_failed"),
        "analyze_failed_count": sum(1 for row in rows if row.get("status") == "analyze_failed"),
        "object_recovery_precision": _safe_div(object_tp, object_pred),
        "object_recovery_recall": _safe_div(object_tp, truth_objects),
        "field_start_precision": _safe_div(start_tp, field_pred),
        "field_start_recall": _safe_div(truth_start_recovered, truth_fields),
        "exact_interval_precision": _safe_div(exact_tp, field_pred),
        "exact_interval_recall": _safe_div(exact_truth_recovered, truth_fields),
        "field_size_accuracy_given_start": _safe_div(exact_truth_recovered, truth_start_recovered),
        "field_kind_accuracy_given_start": _safe_div(kind_tp, start_tp),
        "array_start_recall": _safe_div(array_start_tp, truth_array),
        "array_exact_recall": _safe_div(array_exact_tp, truth_array),
        "object_to_field_association_accuracy": _safe_div(start_tp, field_pred),
        "predicted_heap_object_count": object_pred,
        "truth_object_count": truth_objects,
        "predicted_field_count": field_pred,
        "truth_field_count": truth_fields,
        "field_start_tp": start_tp,
        "exact_interval_tp": exact_tp,
        "failure_taxonomy": dict(sorted(failures.items())),
    }
    return {
        "config": config,
        "metrics": metrics,
        "by_pattern": by_pattern,
    }


def render_field_ground_truth_md(summary: dict[str, Any]) -> str:
    lines = [
        "# BOASan Field-Recovery Ground Truth",
        "",
        "This evaluation compares recovered heap object and field candidates against generated source-layout manifests.",
        "",
        "## Aggregate",
        "",
    ]
    for block in summary.get("configs", []):
        cfg = block["config"]
        metrics = block["metrics"]
        label = f"{cfg['cc']} {cfg['opt']} {'PIE' if cfg['pie'] else 'non-PIE'} {'stripped' if cfg['stripped'] else 'unstripped'}"
        lines.append(f"### {label}")
        for key in (
            "case_count",
            "analyzed_count",
            "object_recovery_precision",
            "object_recovery_recall",
            "field_start_precision",
            "field_start_recall",
            "exact_interval_precision",
            "exact_interval_recall",
            "field_size_accuracy_given_start",
            "field_kind_accuracy_given_start",
            "array_start_recall",
            "array_exact_recall",
        ):
            value = metrics.get(key)
            if isinstance(value, float):
                value_text = f"{value:.3f}"
            else:
                value_text = str(value)
            lines.append(f"- {key}: `{value_text}`")
        if metrics.get("failure_taxonomy"):
            lines.append(f"- failure_taxonomy: `{metrics['failure_taxonomy']}`")
        lines.append("")
    return "\n".join(lines)


def _write_csv(rows: list[dict[str, Any]], path: Path) -> None:
    if not rows:
        return
    fieldnames = sorted({key for row in rows for key in row.keys() if key not in {"truth_fields", "predicted_fields"}})
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def run_field_ground_truth_eval(
    suite_dir: str | Path,
    out_dir: str | Path,
    *,
    cc: str = "cc",
    opts: list[str] | None = None,
    pie: bool = False,
    stripped: bool = False,
    compile_timeout: int = 60,
    analyze_timeout: int = 120,
    limit: int | None = None,
) -> dict[str, Any]:
    suite = Path(suite_dir).resolve()
    output = Path(out_dir)
    build = output / "build"
    output.mkdir(parents=True, exist_ok=True)
    build.mkdir(parents=True, exist_ok=True)
    manifest = read_json(suite / "manifest.json")
    cases = list(manifest.get("cases", []))
    if limit is not None:
        cases = cases[:limit]
    options = AnalysisOptions(
        max_cfg_nodes=None,
        max_disasm_instructions=None,
        max_text_bytes=None,
        max_access_objects=None,
    )
    configs = []
    all_rows: list[dict[str, Any]] = []
    for opt in opts or ["O0"]:
        config = {"cc": cc, "opt": opt, "pie": pie, "stripped": stripped}
        rows: list[dict[str, Any]] = []
        for case in cases:
            source = suite / str(case["source"])
            binary = build / f"{opt}_{'pie' if pie else 'nopie'}_{'strip' if stripped else 'sym'}" / str(case["id"])
            row: dict[str, Any] = {
                "id": case["id"],
                "operation": case.get("operation"),
                "access_pattern": case.get("access_pattern"),
                "expected_bug": bool(case.get("expected_bug")),
                "config": json.dumps(config, sort_keys=True),
                "compile_ok": False,
                "status": "pending",
            }
            try:
                ok, cmd, log = _compile_case(
                    source,
                    binary,
                    cc=cc,
                    opt=opt,
                    pie=pie,
                    stripped=stripped,
                    timeout=compile_timeout,
                )
            except subprocess.TimeoutExpired as exc:
                ok, cmd, log = False, [cc, str(source)], (exc.stdout or "") + (exc.stderr or "")
            row["compile_cmd"] = " ".join(cmd)
            if not ok:
                row.update({"status": "compile_failed", "compile_log_tail": log[-4000:]})
                rows.append(row)
                all_rows.append(row)
                continue
            row["compile_ok"] = True
            try:
                objects, fields = _analyze_binary(binary, options)
            except Exception as exc:  # noqa: BLE001 - persisted as experiment failure context
                row.update({"status": "analyze_failed", "analyze_error": str(exc)})
                rows.append(row)
                all_rows.append(row)
                continue
            case_eval = _evaluate_case(case, objects=objects, fields=fields)
            row.update(case_eval)
            row["status"] = "analyzed"
            rows.append(row)
            all_rows.append(row)
        block = _summarize(rows, config=config)
        configs.append(block)
        write_json(output / f"field_ground_truth_{opt.lower()}.json", {"config": config, "rows": rows, **block})
        _write_csv(rows, output / f"field_ground_truth_{opt.lower()}.csv")

    summary = {
        "suite": str(suite),
        "manifest": manifest.get("name"),
        "case_count": len(cases),
        "configs": configs,
    }
    write_json(output / "field_ground_truth_summary.json", summary)
    write_json(output / "field_ground_truth_rows.json", all_rows)
    _write_csv(all_rows, output / "field_ground_truth_rows.csv")
    (output / "summary.md").write_text(render_field_ground_truth_md(summary), encoding="utf-8")
    return summary
