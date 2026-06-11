from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Iterable

from .field_recovery import field_for_access
from .ir import (
    BinaryInfo,
    CheckPlanEntry,
    FieldCandidate,
    InstrumentationPoint,
    MemoryAccess,
    ObjectCandidate,
    ObjectLayout,
    dataclass_to_dict,
)
from .metadata import write_json


def _hex(value: int) -> str:
    return f"0x{value:x}"


def _disp_expr(base: str, disp: int) -> str:
    if disp == 0:
        return f"[{base}]"
    sign = "+" if disp > 0 else "-"
    return f"[{base}{sign}{_hex(abs(disp))}]"


def _object_base_expr(obj: ObjectLayout) -> str:
    return _disp_expr(obj.base_register, obj.base_disp_bias)


def _field_id(field: FieldCandidate) -> str:
    return f"{field.object_id}:field_{field.offset:x}"


def _c_string(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _field_size(field: FieldCandidate) -> int:
    return int(field.size or 0)


def _object_size(obj: ObjectCandidate) -> int:
    return int(obj.size or 0)


def _field_metadata_name(obj: ObjectCandidate) -> str:
    safe = "".join(ch if ch.isalnum() else "_" for ch in obj.id)
    return f"boasan_fields_{safe}"


def _base_expr_for_access(access: MemoryAccess, objects_by_id: dict[str, ObjectCandidate]) -> str:
    if access.object_id and access.object_id in objects_by_id:
        return objects_by_id[access.object_id].base_expr
    return "/* unknown_base */"


def _field_for_access_id(access: MemoryAccess, fields_by_id: dict[str, FieldCandidate]) -> FieldCandidate | None:
    if access.field_id is None:
        return None
    return fields_by_id.get(access.field_id)


def _check_kind(access: MemoryAccess) -> str:
    return "bulk_check" if access.instruction.startswith("call ") or "bulk" in access.reason else "field_check"


def _check_point(
    access: MemoryAccess,
    obj: ObjectCandidate,
    field: FieldCandidate,
) -> InstrumentationPoint:
    site = _hex(access.instr_addr or access.address)
    return InstrumentationPoint(
        instr_addr=access.instr_addr or access.address,
        kind=_check_kind(access),  # type: ignore[arg-type]
        before_or_after="before",
        runtime_call="boasan_check_field",
        args=[
            obj.base_expr,
            str(_object_size(obj)),
            str(field.offset),
            str(_field_size(field)),
            access.access_expr,
            str(access.access_size),
            "1" if access.is_write else "0",
            _c_string(site),
        ],
        reason=access.reason,
    )


def _register_point(obj: ObjectCandidate, fields: list[FieldCandidate]) -> InstrumentationPoint | None:
    if obj.kind != "heap" or obj.allocation_site is None:
        return None
    if obj.size is None:
        return None
    known_fields = [field for field in fields if field.object_id == obj.id]
    if known_fields:
        fields_arg = _field_metadata_name(obj)
        count_arg = str(len(known_fields))
    else:
        fields_arg = "NULL"
        count_arg = "0"
    return InstrumentationPoint(
        instr_addr=obj.allocation_site,
        kind="object_register",
        before_or_after="after",
        runtime_call="boasan_register_object",
        args=[
            "rax",
            str(obj.size),
            fields_arg,
            count_arg,
        ],
        reason=f"register heap object allocated at {_hex(obj.allocation_site)}",
    )


def generate_instrumentation_points(
    image: BinaryInfo,
    objects: list[ObjectCandidate],
    fields: list[FieldCandidate],
    accesses: list[MemoryAccess],
) -> list[InstrumentationPoint]:
    objects_by_id = {obj.id: obj for obj in objects}
    fields_by_id = {_field_id(field): field for field in fields}
    points: list[InstrumentationPoint] = []

    for access in accesses:
        if not access.needs_check:
            continue
        if access.object_id is None:
            continue
        obj = objects_by_id.get(access.object_id)
        field = _field_for_access_id(access, fields_by_id)
        if obj is None or field is None:
            continue
        points.append(_check_point(access, obj, field))

    fields_by_object: dict[str, list[FieldCandidate]] = defaultdict(list)
    for field in fields:
        fields_by_object[field.object_id].append(field)
    for obj in objects:
        point = _register_point(obj, fields_by_object.get(obj.id, []))
        if point is not None:
            points.append(point)

    return sorted(points, key=lambda point: (point.instr_addr, point.before_or_after != "before", point.kind))


def instrumentation_plan_to_dict(
    image: BinaryInfo,
    objects: list[ObjectCandidate],
    fields: list[FieldCandidate],
    accesses: list[MemoryAccess],
    points: list[InstrumentationPoint],
) -> dict[str, object]:
    point_counts: dict[str, int] = defaultdict(int)
    for point in points:
        point_counts[point.kind] += 1
    return {
        "binary": {
            "path": image.path,
            "arch": image.arch,
            "entry": image.entry,
            "text_base": image.text_base,
            "is_pie": image.is_pie,
        },
        "object_count": len(objects),
        "field_count": len(fields),
        "access_count": len(accesses),
        "instrumentation_point_count": len(points),
        "point_counts_by_kind": dict(sorted(point_counts.items())),
        "check_policy": {
            "fatal_field_check_min_confidence": 0.8,
            "nonfatal_points_are_emitted_for_optional_warnings": True,
            "runtime_fast_path": "boasan_check_field",
            "runtime_lookup_path": "boasan_check_field_lookup",
        },
        "points": dataclass_to_dict(points),
        "field_metadata": _field_metadata_blocks(objects, fields),
    }


def _field_metadata_blocks(objects: list[ObjectCandidate], fields: list[FieldCandidate]) -> list[dict[str, object]]:
    blocks: list[dict[str, object]] = []
    fields_by_object: dict[str, list[FieldCandidate]] = defaultdict(list)
    for field in fields:
        fields_by_object[field.object_id].append(field)
    for obj in objects:
        obj_fields = fields_by_object.get(obj.id, [])
        if not obj_fields:
            continue
        blocks.append(
            {
                "object_id": obj.id,
                "symbol": _field_metadata_name(obj),
                "fields": [
                    {
                        "offset": field.offset,
                        "size": field.size,
                        "kind": field.kind,
                        "confidence": int(round(field.confidence * 100)),
                    }
                    for field in sorted(obj_fields, key=lambda item: item.offset)
                ],
            }
        )
    return blocks


def write_instrumentation_plan_json(
    image: BinaryInfo,
    objects: list[ObjectCandidate],
    fields: list[FieldCandidate],
    accesses: list[MemoryAccess],
    points: list[InstrumentationPoint],
    output_path: str | Path = "out/instrumentation_plan.json",
) -> None:
    write_json(output_path, instrumentation_plan_to_dict(image, objects, fields, accesses, points))


def render_instrumentation_plan_md(
    image: BinaryInfo,
    points: list[InstrumentationPoint],
    objects: list[ObjectCandidate] | None = None,
    fields: list[FieldCandidate] | None = None,
) -> str:
    lines = [
        "# BOASan Instrumentation Plan",
        "",
        f"- Binary: `{image.path}`",
        f"- Arch: `{image.arch}`",
        f"- Points: `{len(points)}`",
        "",
    ]

    if objects is not None and fields is not None:
        lines.extend([
            "## Metadata",
            "",
            f"- Objects: `{len(objects)}`",
            f"- Fields: `{len(fields)}`",
            "",
        ])

    lines.extend(["## Points", ""])
    if not points:
        lines.append("No instrumentation points were selected.")
        lines.append("")
    for point in points:
        args = ", ".join(point.args)
        lines.extend(
            [
                f"### {_hex(point.instr_addr)} `{point.kind}`",
                "",
                f"- Position: `{point.before_or_after}`",
                f"- Runtime call: `{point.runtime_call}({args})`",
                f"- Reason: {point.reason}",
                "",
            ]
        )
    return "\n".join(lines)


def write_instrumentation_plan_md(
    image: BinaryInfo,
    points: list[InstrumentationPoint],
    output_path: str | Path = "out/instrumentation_plan.md",
    objects: list[ObjectCandidate] | None = None,
    fields: list[FieldCandidate] | None = None,
) -> None:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_instrumentation_plan_md(image, points, objects, fields), encoding="utf-8")


# ---------------------------------------------------------------------------
# Legacy instrumentation plan used by the initial field-layout MVP.
# ---------------------------------------------------------------------------


def _assembly_sketch(access: MemoryAccess, obj: ObjectLayout, field_offset: int, field_size: int) -> list[str]:
    return [
        f"; BOASan check before {_hex(access.address)}: {access.instruction}",
        "; backend must preserve clobbered caller-saved registers around this call",
        f"lea r11, {access.operand.text}",
        f"lea r10, {_object_base_expr(obj)}",
        "mov rdi, r11",
        f"mov rsi, {_hex(access.access_size)}",
        "mov rdx, r10",
        f"mov rcx, {_hex(obj.size)}",
        f"mov r8, {_hex(field_offset)}",
        f"mov r9, {_hex(field_size)}",
        "call __boasan_check_field",
    ]


def build_instrumentation_plan(
    objects: list[ObjectLayout],
    accesses: Iterable[MemoryAccess],
    *,
    min_confidence: float = 0.60,
) -> list[CheckPlanEntry]:
    object_by_id = {obj.object_id: obj for obj in objects}
    plan: list[CheckPlanEntry] = []
    for access in accesses:
        if access.object_id is None or access.field_id is None or access.normalized_offset is None:
            continue
        obj = object_by_id.get(access.object_id)
        if obj is None:
            continue
        field = field_for_access(access, objects)
        if field is None:
            continue
        confidence = min(access.confidence, obj.confidence, field.confidence)
        if confidence < min_confidence:
            continue
        violation_static = (
            access.normalized_offset < field.offset
            or access.normalized_offset + access.access_size > field.end
        )
        reason = "field-sensitive access"
        if violation_static:
            reason = "access crosses recovered field boundary"
        plan.append(
            CheckPlanEntry(
                address=access.address,
                instruction=access.instruction,
                operand=access.operand.text,
                access_kind=access.access_kind,
                access_size=access.access_size,
                object_id=obj.object_id,
                field_id=field.field_id,
                object_size=obj.size,
                field_offset=field.offset,
                field_size=field.size,
                access_offset=access.normalized_offset,
                confidence=confidence,
                violation_static=violation_static,
                reason=reason,
                assembly_sketch=_assembly_sketch(access, obj, field.offset, field.size),
            )
        )
    return sorted(plan, key=lambda entry: (not entry.violation_static, entry.address))
