from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .metadata import AnalysisResult, read_json, result_to_dict, write_json


def _addr(address: int) -> str:
    return f"0x{address:x}"


def render_json(result: AnalysisResult, *, include_accesses: bool = True) -> str:
    return json.dumps(result_to_dict(result, include_accesses=include_accesses), indent=2, sort_keys=True)


def render_text(result: AnalysisResult) -> str:
    lines: list[str] = []
    static_violations = [entry for entry in result.plan if entry.violation_static]
    lines.append("BOASan analysis report")
    lines.append(f"binary: {result.image.path}")
    lines.append(f"arch: {result.image.arch} pie={result.image.is_pie}")
    lines.append(
        "summary: "
        f"objects={len(result.objects)} "
        f"fields={sum(len(obj.fields) for obj in result.objects)} "
        f"accesses={len(result.accesses)} "
        f"checks={len(result.plan)} "
        f"static_field_violations={len(static_violations)}"
    )
    lines.append("")
    lines.append("Recovered objects")
    if not result.objects:
        lines.append("  none")
    for obj in result.objects:
        lines.append(
            f"  {obj.object_id}: kind={obj.kind} base={obj.base_register} "
            f"bias={obj.base_disp_bias} size={obj.size} "
            f"confidence={obj.confidence:.2f} accesses={obj.access_count}"
        )
        for field in obj.fields:
            evidence = ", ".join(_addr(address) for address in field.evidence_addresses[:4])
            if len(field.evidence_addresses) > 4:
                evidence += ", ..."
            lines.append(
                f"    {field.field_id}: off={field.offset} size={field.size} "
                f"confidence={field.confidence:.2f} accesses={field.access_count} "
                f"evidence=[{evidence}]"
            )
    lines.append("")
    lines.append("Instrumentation plan")
    if not result.plan:
        lines.append("  none")
    for entry in result.plan:
        marker = "VIOLATION" if entry.violation_static else "check"
        lines.append(
            f"  [{marker}] {_addr(entry.address)} {entry.instruction} "
            f"operand={entry.operand} access_size={entry.access_size} "
            f"field=({entry.field_offset},{entry.field_size}) "
            f"confidence={entry.confidence:.2f}"
        )
        lines.append(f"    reason: {entry.reason}")
    return "\n".join(lines) + "\n"


def _load_json_if_exists(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    data = read_json(path)
    return data if isinstance(data, dict) else {}


def load_pipeline_outputs(out_dir: str | Path) -> dict[str, Any]:
    root = Path(out_dir)
    return {
        "disasm": _load_json_if_exists(root / "disasm.json"),
        "objects": _load_json_if_exists(root / "objects.json"),
        "fields": _load_json_if_exists(root / "fields.json"),
        "accesses": _load_json_if_exists(root / "accesses.json"),
        "instrumentation": _load_json_if_exists(root / "instrumentation_plan.json"),
        "analysis": _load_json_if_exists(root / "analysis_meta.json"),
    }


def pipeline_summary(data: dict[str, Any]) -> dict[str, Any]:
    disasm = data.get("disasm", {})
    objects = data.get("objects", {})
    fields = data.get("fields", {})
    accesses = data.get("accesses", {})
    instrumentation = data.get("instrumentation", {})
    analysis = data.get("analysis", {})
    budget = analysis.get("budget", {}) if isinstance(analysis, dict) else {}

    field_items = fields.get("fields", [])
    access_items = accesses.get("accesses", [])
    point_items = instrumentation.get("points", [])
    confidence_bands = fields.get("confidence_bands") or {
        "high": sum(1 for field in field_items if float(field.get("confidence", 0.0)) >= 0.8),
        "medium": sum(1 for field in field_items if 0.5 <= float(field.get("confidence", 0.0)) < 0.8),
        "low": sum(1 for field in field_items if float(field.get("confidence", 0.0)) < 0.5),
    }

    high_conf_arrays = [
        field
        for field in field_items
        if field.get("kind") == "array" and float(field.get("confidence", 0.0)) >= 0.8
    ]
    high_conf_array_count = fields.get("high_confidence_array_field_count")
    if high_conf_array_count is None:
        high_conf_array_count = fields.get("checkable_array_field_count", len(high_conf_arrays))
    skipped_uncertain = [
        item
        for item in access_items
        if item.get("optional_warning") or (
            item.get("needs_check") and not item.get("fatal_check")
        )
    ]
    binary_info = (
        disasm.get("binary")
        or objects.get("binary")
        or fields.get("binary")
        or accesses.get("binary")
        or instrumentation.get("binary")
        or {}
    )
    degraded = bool(
        analysis.get("disasm_truncated")
        or analysis.get("access_object_scope_capped")
        or budget.get("skipped_function_count", 0)
        or budget.get("skipped_instruction_count", 0)
    )

    return {
        "binary": binary_info,
        "function_count": disasm.get("function_count", len(disasm.get("functions", []))),
        "instruction_count": disasm.get("instruction_count", 0),
        "memory_access_count": accesses.get("access_count", len(access_items)),
        "recovered_object_count": objects.get("object_count", len(objects.get("objects", []))),
        "recovered_field_count": fields.get("field_count", len(field_items)),
        "high_confidence_array_field_count": high_conf_array_count,
        "instrumentation_point_count": instrumentation.get("instrumentation_point_count", len(point_items)),
        "point_counts_by_kind": instrumentation.get("point_counts_by_kind", {}),
        "field_confidence_bands": confidence_bands,
        "skipped_uncertain_case_count": len(skipped_uncertain),
        "fatal_check_count": accesses.get("fatal_check_count", 0),
        "optional_warning_count": accesses.get("optional_warning_count", 0),
        "check_policy": {
            "fields": fields.get("check_policy", {}),
            "accesses": accesses.get("check_policy", {}),
            "instrumentation": instrumentation.get("check_policy", {}),
        },
        "high_confidence_array_fields": high_conf_arrays,
        "instrumentation_points": point_items,
        "skipped_uncertain_cases": skipped_uncertain,
        "objects": objects.get("objects", []),
        "fields": field_items,
        "analysis_options": analysis.get("options", {}) if isinstance(analysis, dict) else {},
        "degraded": degraded,
        "analysis_budget": budget,
        "skipped_function_count": budget.get("skipped_function_count", 0),
        "skipped_instruction_count": budget.get("skipped_instruction_count", 0),
        "analyzed_instruction_count": budget.get("analyzed_instruction_count", 0),
        "total_instruction_count": budget.get("total_instruction_count", disasm.get("instruction_count", 0)),
        "cfg_omitted_count": budget.get("cfg_omitted_count", 0),
        "disasm_truncated": bool(analysis.get("disasm_truncated", False)),
        "disassembled_instruction_count": analysis.get("disassembled_instruction_count", disasm.get("instruction_count", 0)),
        "text_size": analysis.get("text_size", binary_info.get("text_size", 0)) if isinstance(analysis, dict) else binary_info.get("text_size", 0),
        "access_object_scope_capped": bool(analysis.get("access_object_scope_capped", False)),
        "access_object_input_count": analysis.get("access_object_input_count", 0),
        "access_object_analyzed_count": analysis.get("access_object_analyzed_count", 0),
        "access_object_skipped_count": analysis.get("access_object_skipped_count", 0),
    }


def render_pipeline_report(summary: dict[str, Any]) -> str:
    binary = summary.get("binary", {})
    lines = [
        "# BOASan Report",
        "",
        f"- Binary: `{binary.get('path', '<unknown>')}`",
        f"- Arch: `{binary.get('arch', '<unknown>')}`",
        f"- PIE/PIC: `{binary.get('is_pie', False)}`",
        "",
        "## Summary",
        "",
        f"- Functions: `{summary.get('function_count', 0)}`",
        f"- Instructions: `{summary.get('instruction_count') or summary.get('total_instruction_count', 0)}`",
        f"- Memory accesses: `{summary.get('memory_access_count', 0)}`",
        f"- Recovered objects: `{summary.get('recovered_object_count', 0)}`",
        f"- Recovered fields: `{summary.get('recovered_field_count', 0)}`",
        f"- High-confidence array fields: `{summary.get('high_confidence_array_field_count', 0)}`",
        f"- Instrumentation points: `{summary.get('instrumentation_point_count', 0)}`",
        f"- Fatal checks: `{summary.get('fatal_check_count', 0)}`",
        f"- Optional warnings: `{summary.get('optional_warning_count', 0)}`",
        f"- Skipped uncertain cases: `{summary.get('skipped_uncertain_case_count', 0)}`",
        f"- Degraded analysis: `{summary.get('degraded', False)}`",
        f"- Disassembly truncated: `{summary.get('disasm_truncated', False)}`",
        f"- Access object scope capped: `{summary.get('access_object_scope_capped', False)}`",
    ]

    if summary.get("degraded"):
        budget = summary.get("analysis_budget", {})
        lines.extend(
            [
                "## Analysis Budget",
                "",
                f"- Analyzed instructions: `{budget.get('analyzed_instruction_count', 0)}`",
                f"- Disassembled instructions: `{summary.get('disassembled_instruction_count', 0)}`",
                f"- Text size: `{summary.get('text_size', 0)}` bytes",
                f"- Skipped instructions: `{budget.get('skipped_instruction_count', 0)}`",
                f"- Skipped functions: `{budget.get('skipped_function_count', 0)}`",
                f"- CFGs omitted: `{budget.get('cfg_omitted_count', 0)}`",
                f"- Access objects analyzed: `{summary.get('access_object_analyzed_count', 0)}`",
                f"- Access objects skipped: `{summary.get('access_object_skipped_count', 0)}`",
            ]
        )
        skipped_functions = budget.get("skipped_functions", [])
        for item in skipped_functions[:10]:
            lines.append(
                f"- Skipped `{item.get('name')}` at `0x{int(item.get('start', 0)):x}`: {item.get('reason')}"
            )
        lines.append("")

    lines.extend(["", "## Confidence", ""])

    bands = summary.get("field_confidence_bands", {})
    lines.extend(
        [
            f"- Field confidence high: `{bands.get('high', 0)}`",
            f"- Field confidence medium: `{bands.get('medium', 0)}`",
            f"- Field confidence low: `{bands.get('low', 0)}`",
        ]
    )
    point_counts = summary.get("point_counts_by_kind", {})
    if point_counts:
        for kind, count in sorted(point_counts.items()):
            lines.append(f"- Instrumentation `{kind}`: `{count}`")
    lines.extend([
        "",
        "## Recovered Objects",
        "",
    ])

    objects = summary.get("objects", [])
    if not objects:
        lines.append("No object candidates recovered.")
        lines.append("")
    for obj in objects:
        lines.append(
            f"- `{obj.get('id')}` kind=`{obj.get('kind')}` base=`{obj.get('base_expr')}` "
            f"size=`{obj.get('size')}` confidence=`{obj.get('confidence')}`"
        )
    if objects:
        lines.append("")

    lines.extend(["## Recovered Fields", ""])
    fields = summary.get("fields", [])
    if not fields:
        lines.append("No field candidates recovered.")
        lines.append("")
    for field in fields:
        marker = " checkable-array" if field.get("allow_intra_object_check") else ""
        lines.append(
            f"- `{field.get('object_id')}:field_{int(field.get('offset', 0)):x}` "
            f"offset=`{field.get('offset')}` size=`{field.get('size')}` "
            f"kind=`{field.get('kind')}` confidence=`{field.get('confidence')}`{marker}"
        )
    if fields:
        lines.append("")

    lines.extend(["## High-Confidence Array Fields", ""])
    arrays = summary.get("high_confidence_array_fields", [])
    if not arrays:
        lines.append("No high-confidence array fields recovered.")
        lines.append("")
    for field in arrays:
        offset = int(field.get("offset", 0))
        size = field.get("size")
        end = "unknown" if size is None else str(offset + int(size))
        lines.append(
            f"- `{field.get('object_id')}:field_{offset:x}` "
            f"range=`[{offset}, {end})`"
        )
    if arrays:
        lines.append("")

    lines.extend(["## Instrumentation Points", ""])
    points = summary.get("instrumentation_points", [])
    if not points:
        lines.append("No instrumentation points selected.")
        lines.append("")
    for point in points:
        args = ", ".join(str(arg) for arg in point.get("args", []))
        lines.append(
            f"- `0x{int(point.get('instr_addr', 0)):x}` `{point.get('kind')}` "
            f"`{point.get('before_or_after')}` `{point.get('runtime_call')}({args})`"
        )
    if points:
        lines.append("")

    lines.extend(["## Skipped Uncertain Cases", ""])
    skipped = summary.get("skipped_uncertain_cases", [])
    if not skipped:
        lines.append("No uncertain cases were skipped.")
        lines.append("")
    for item in skipped:
        lines.append(
            f"- `0x{int(item.get('instr_addr') or item.get('address') or 0):x}` "
            f"field=`{item.get('field_id')}` confidence=`{item.get('confidence')}` "
            f"reason={item.get('reason')}"
        )
    lines.append("")
    return "\n".join(lines)


def write_pipeline_report(out_dir: str | Path, data: dict[str, Any] | None = None) -> dict[str, Any]:
    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)
    if data is None and (root / "report.json").exists():
        return read_json(root / "report.json")
    outputs = data or load_pipeline_outputs(root)
    summary = pipeline_summary(outputs)
    write_json(root / "report.json", summary)
    (root / "report.md").write_text(render_pipeline_report(summary), encoding="utf-8")
    return summary
