from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .trap_backend import TrapPatchPoint, collect_trap_patch_points, write_trap_metadata
from ..elf_loader import canonical_import_name
from ..metadata import write_json


E9_BULK_MIN_FIELD_SIZE = 4
BULK_WRITE_ROUTINES = {"memcpy", "memmove", "memset", "strncpy", "strcpy", "memcpy_chk"}

REG64_ALIASES = {
    "al": "rax",
    "ah": "rax",
    "ax": "rax",
    "eax": "rax",
    "rax": "rax",
    "bl": "rbx",
    "bh": "rbx",
    "bx": "rbx",
    "ebx": "rbx",
    "rbx": "rbx",
    "cl": "rcx",
    "ch": "rcx",
    "cx": "rcx",
    "ecx": "rcx",
    "rcx": "rcx",
    "dl": "rdx",
    "dh": "rdx",
    "dx": "rdx",
    "edx": "rdx",
    "rdx": "rdx",
    "sil": "rsi",
    "si": "rsi",
    "esi": "rsi",
    "rsi": "rsi",
    "dil": "rdi",
    "di": "rdi",
    "edi": "rdi",
    "rdi": "rdi",
    "bpl": "rbp",
    "bp": "rbp",
    "ebp": "rbp",
    "rbp": "rbp",
    "spl": "rsp",
    "sp": "rsp",
    "esp": "rsp",
    "rsp": "rsp",
}
for _index in range(8, 16):
    REG64_ALIASES[f"r{_index}b"] = f"r{_index}"
    REG64_ALIASES[f"r{_index}w"] = f"r{_index}"
    REG64_ALIASES[f"r{_index}d"] = f"r{_index}"
    REG64_ALIASES[f"r{_index}"] = f"r{_index}"

ARG_REGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
ValueExpr = tuple[str, str, int]


@dataclass
class E9PatchRule:
    instr_addr: int
    match: str
    patch: str
    helper: str
    kind: str
    before_or_after: str
    runtime_call: str
    args: list[str]
    reason: str
    mode: str = "helper_call"
    support_level: str = "scaffold"


@dataclass
class E9CallCheckPoint:
    trap_point: TrapPatchPoint
    object_size: int
    field_offset: int
    field_size: int
    helper: str
    asm: str
    object_base_expr: str
    object_base_adjust_expr: str | None = None
    object_base_stack_disp: int | None = None


@dataclass
class E9BulkCheckPoint:
    instr_addr: int
    object_size: int
    field_offset: int
    field_size: int
    access_size: int
    helper: str
    asm: str
    routine: str
    pointer_expr: str
    size_expr: str
    source_expr: str
    reason: str
    object_base_expr: str | None = None
    object_base_adjust: int = 0


SUB_FUNCTION_RE = re.compile(r"^sub_([0-9a-fA-F]+)$")


def _safe_name(prefix: str, address: int, index: int) -> str:
    return f"{prefix}_{address:x}_{index}"


def _point_helper(point: dict[str, Any], index: int) -> str:
    prefix = {
        "field_check": "boasan_e9_field_check",
        "bulk_check": "boasan_e9_bulk_check",
        "object_register": "boasan_e9_object_register",
    }.get(point.get("kind"), "boasan_e9_unknown")
    return _safe_name(prefix, int(point["instr_addr"]), index)


def build_e9patch_rules(plan: dict[str, Any], *, mode: str = "helper-call") -> list[E9PatchRule]:
    """Convert BOASan instrumentation points into E9Tool match/patch pairs.

    This MVP emits address-specific rules.  ``helper-call`` mode routes each
    patch to a named helper scaffold.  ``trap`` mode emits E9Patch
    ``replace trap`` rules for sites that should be paired with BOASan trap
    metadata.
    The exact rule syntax still has to be validated against the installed
    E9Patch version before claiming end-to-end binary rewriting.
    """
    if mode not in {"helper-call", "trap"}:
        raise ValueError(f"unsupported E9Patch backend mode: {mode}")
    rules: list[E9PatchRule] = []
    for index, point in enumerate(plan.get("points", [])):
        address = int(point["instr_addr"])
        helper = _point_helper(point, index)
        if mode == "trap":
            patch = "replace trap"
            support_level = "trap_rule_scaffold"
        else:
            patch = f"call[naked] entry@{helper}"
            support_level = "helper_abi_scaffold"
        rules.append(
            E9PatchRule(
                instr_addr=address,
                match=f"addr == 0x{address:x}",
                patch=patch,
                helper=helper,
                kind=str(point.get("kind", "unknown")),
                before_or_after=str(point.get("before_or_after", "before")),
                runtime_call=str(point.get("runtime_call", "")),
                args=[str(arg) for arg in point.get("args", [])],
                reason=str(point.get("reason", "")),
                mode=mode,
                support_level=support_level,
            )
        )
    return rules


def _shell_quote(value: str) -> str:
    return shlex.quote(value)


def build_e9tool_argv(
    binary: str,
    output_binary: str,
    rules: list[E9PatchRule],
    *,
    e9tool: str = "e9tool",
    helper_object: str | None = None,
    extra_options: list[str] | None = None,
) -> list[str]:
    argv = [e9tool, "--syntax=intel"]
    if extra_options:
        argv.extend(extra_options)
    for rule in rules:
        argv.extend(["-M", rule.match, "-P", rule.patch])
    if helper_object:
        argv.extend(["-O", helper_object])
    argv.extend(["-o", output_binary, binary])
    return argv


def render_e9tool_command(
    binary: str,
    output_binary: str,
    rules: list[E9PatchRule],
    *,
    e9tool: str = "e9tool",
    helper_object: str | None = None,
    extra_options: list[str] | None = None,
) -> str:
    return " ".join(
        _shell_quote(part)
        for part in build_e9tool_argv(
            binary,
            output_binary,
            rules,
            e9tool=e9tool,
            helper_object=helper_object,
            extra_options=extra_options,
        )
    )


def build_e9_trap_rules(points: list[TrapPatchPoint]) -> list[E9PatchRule]:
    rules: list[E9PatchRule] = []
    for index, point in enumerate(points):
        rules.append(
            E9PatchRule(
                instr_addr=point.address,
                match=f"addr == 0x{point.address:x}",
                patch="replace trap",
                helper=_safe_name("boasan_e9_trap", point.address, index),
                kind="trap_field_check",
                before_or_after="replace",
                runtime_call="BOASAN_TRAP_METADATA",
                args=[
                    f"site={point.site}",
                    f"op={point.operation}",
                    f"base={point.base_reg}",
                    f"index={point.index_reg}",
                    f"scale={point.scale}",
                    f"disp={point.disp}",
                    f"access_size={point.access_size}",
                ],
                reason=point.reason,
                mode="trap",
                support_level="e9_replace_trap",
            )
        )
    return rules


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _heaparg_register(object_id: str) -> str | None:
    parts = object_id.split(":")
    if len(parts) >= 4 and parts[0] == "heaparg":
        return parts[2]
    return None


def _register_expr(value: str | None) -> str | None:
    if not value:
        return None
    if value.startswith("["):
        return None
    if value == "none":
        return None
    return value


def _norm_reg(value: str | None) -> str | None:
    if not value:
        return None
    return REG64_ALIASES.get(value.lower(), value.lower())


def _operand_reg(operand: dict[str, Any] | None) -> str | None:
    if not operand or str(operand.get("kind") or "") != "reg":
        return None
    return _norm_reg(str(operand.get("reg") or ""))


def _operand_imm(operand: dict[str, Any] | None) -> int | None:
    if not operand or str(operand.get("kind") or "") != "imm" or operand.get("imm") is None:
        return None
    return int(operand["imm"])


def _operand_stack_key(operand: dict[str, Any] | None) -> tuple[str, int] | None:
    if not operand or str(operand.get("kind") or "") != "mem":
        return None
    base = _norm_reg(str(operand.get("mem_base") or ""))
    if base not in {"rbp", "rsp"}:
        return None
    if operand.get("mem_index"):
        return None
    return (base, int(operand.get("mem_disp") or 0))


def _operand_mem_value(operand: dict[str, Any] | None, regs: dict[str, ValueExpr]) -> ValueExpr | None:
    if not operand or str(operand.get("kind") or "") != "mem":
        return None
    base = _norm_reg(str(operand.get("mem_base") or ""))
    index = _norm_reg(str(operand.get("mem_index") or ""))
    if index:
        return None
    value = regs.get(base or "")
    if value is None or value[0] == "const":
        return None
    return (value[0], value[1], value[2] + int(operand.get("mem_disp") or 0))


def _dest_operand(instruction: dict[str, Any]) -> dict[str, Any] | None:
    operands = instruction.get("operands") or []
    return operands[0] if operands else None


def _src_operand(instruction: dict[str, Any], index: int = 1) -> dict[str, Any] | None:
    operands = instruction.get("operands") or []
    return operands[index] if len(operands) > index else None


def _object_base_expr(obj: dict[str, Any], fallback: str | None = None) -> str:
    object_id = str(obj.get("id") or "")
    heaparg = _heaparg_register(object_id)
    if heaparg:
        return heaparg
    base_expr = _register_expr(str(obj.get("base_expr") or ""))
    if base_expr:
        return base_expr
    fallback_expr = _register_expr(fallback)
    if fallback_expr:
        return fallback_expr
    return "mem[0].base"


def _function_start_from_name(name: str | None) -> int | None:
    if not name:
        return None
    match = SUB_FUNCTION_RE.match(name)
    if match:
        return int(match.group(1), 16)
    if name.startswith("0x"):
        try:
            return int(name, 16)
        except ValueError:
            return None
    return None


def _function_ranges(analysis: Path) -> list[dict[str, Any]]:
    disasm_path = analysis / "disasm.json"
    if not disasm_path.exists():
        return []
    disasm = _load_json(disasm_path)
    ranges: list[dict[str, Any]] = []
    for function in disasm.get("functions", []):
        start = int(function.get("start") or 0)
        end = int(function.get("end") or 0)
        if start <= 0 or end <= start:
            continue
        name = str(function.get("name") or f"sub_{start:x}")
        ranges.append({"start": start, "end": end, "name": name})
    return sorted(ranges, key=lambda item: (int(item["start"]), int(item["end"])))


def _function_for_address(address: int, ranges: list[dict[str, Any]]) -> dict[str, Any] | None:
    matches = [item for item in ranges if int(item["start"]) <= address < int(item["end"])]
    if not matches:
        return None
    return min(matches, key=lambda item: int(item["end"]) - int(item["start"]))


def _has_reliable_object_base(obj: dict[str, Any], trap: TrapPatchPoint) -> bool:
    if _heaparg_register(str(obj.get("id") or "")):
        return True
    if _register_expr(str(obj.get("base_expr") or "")):
        return True
    return trap.index_reg != "none" and bool(_register_expr(trap.base_reg))


def _effective_array_field_size(field: dict[str, Any], object_fields: list[dict[str, Any]]) -> int:
    """Coalesce array-of-struct subfields into one sanitizer range.

    Field recovery may represent an array-of-struct as indexed subfields at
    offsets 0, 8, ... .  For a field-sensitive bounds check, the safe range for
    the first subfield is the full repeated array prefix, not just one element's
    subfield width.
    """
    offset = int(field.get("offset") or 0)
    size = int(field.get("size") or 0)
    if str(field.get("kind")) != "array":
        return size
    end = offset + size
    for other in object_fields:
        if str(other.get("kind")) != "array":
            continue
        other_offset = int(other.get("offset") or 0)
        other_size = int(other.get("size") or 0)
        if other_offset < offset:
            continue
        # Keep this narrow: coalesce adjacent indexed subfields from the same
        # struct element, not unrelated arrays far apart in the object.
        if other_offset - offset <= 16:
            end = max(end, other_offset + other_size)
    return max(size, end - offset)


def _repair_prefix_field_size_from_init(
    *,
    field_offset: int,
    field_size: int,
    object_size: int,
    init_field_size: int | None,
) -> int:
    """Use allocation-time zeroing/copy evidence to repair prefix array size.

    Optimized binaries sometimes leave a spurious 1-byte field at offset zero
    after sibling-boundary capping.  If the allocator site immediately
    initializes a larger prefix, prefer that concrete prefix size for the E9
    helper selection.  The same repair also preserves the previous behavior of
    narrowing whole-object array fields.
    """
    if field_offset != 0 or not init_field_size:
        return field_size
    if not (E9_BULK_MIN_FIELD_SIZE <= init_field_size < object_size):
        return field_size
    if field_size >= object_size or 0 < field_size < E9_BULK_MIN_FIELD_SIZE:
        return int(init_field_size)
    return field_size


def _routine_from_access(access: dict[str, Any]) -> str | None:
    text = f"{access.get('reason') or ''} {access.get('instruction') or ''}".lower()
    for routine in ("memcpy_chk", "memcpy", "memmove", "memset", "strncpy", "strcpy"):
        if routine in text:
            return routine
    return None


def _bulk_pointer_expr(access: dict[str, Any], routine: str) -> str | None:
    expr = str(access.get("access_expr") or "")
    if expr in {"rdi", "rsi"}:
        return expr
    if bool(access.get("is_write")):
        return "rdi"
    if bool(access.get("is_read")) and routine in {"memcpy", "memmove", "strcpy", "strncpy", "memcpy_chk"}:
        return "rsi"
    return None


def _bulk_size_expr(routine: str, access: dict[str, Any]) -> str | None:
    if routine == "strcpy":
        return "rsi"
    if routine in {"memcpy", "memmove", "memset", "strncpy", "memcpy_chk"}:
        return "rdx"
    size = int(access.get("access_size") or 0)
    if size > 0:
        return f"{size}ull"
    return None


def _bulk_source_expr(routine: str, access: dict[str, Any]) -> str:
    if routine in {"memcpy", "memmove", "strcpy", "strncpy", "memcpy_chk"}:
        return "rsi"
    return "NULL"


def _heaparg_array_layouts(
    objects: list[dict[str, Any]],
    fields: list[dict[str, Any]],
    init_field_sizes_by_alloc: dict[int, int] | None = None,
) -> list[dict[str, Any]]:
    init_field_sizes_by_alloc = init_field_sizes_by_alloc or {}
    array_fields_by_object: dict[str, list[dict[str, Any]]] = {}
    fields_by_object: dict[str, list[dict[str, Any]]] = {}
    for field in fields:
        if field.get("size") is None:
            continue
        object_id = str(field.get("object_id") or "")
        fields_by_object.setdefault(object_id, []).append(field)
        if str(field.get("kind") or "") != "array":
            continue
        array_fields_by_object.setdefault(object_id, []).append(field)

    layouts: list[dict[str, Any]] = []
    for obj in objects:
        object_id = str(obj.get("id") or "")
        function = str(obj.get("function") or "")
        if (not object_id.startswith("heaparg:") or str(obj.get("kind")) != "heap"
                or not function or int(obj.get("source_offset") or 0) > 0):
            continue
        object_size = int(obj.get("size") or 0)
        if object_size <= 0:
            continue
        object_fields = sorted(array_fields_by_object.get(object_id, []), key=lambda field: int(field.get("offset") or 0))
        all_object_fields = sorted(fields_by_object.get(object_id, []), key=lambda field: int(field.get("offset") or 0))
        if not object_fields:
            continue
        # The callee-local pointer fallback is intentionally narrow: it tracks
        # the first recovered array field for heap arguments. This covers common
        # output-buffer idioms such as outptr += n without pretending to solve
        # arbitrary interprocedural field selection.
        field = object_fields[0]
        field_offset = int(field.get("offset") or 0)
        field_size = _effective_array_field_size(field, object_fields)
        init_field_size = init_field_sizes_by_alloc.get(int(obj.get("allocation_site") or 0))
        field_size = _repair_prefix_field_size_from_init(
            field_offset=field_offset,
            field_size=field_size,
            object_size=object_size,
            init_field_size=init_field_size,
        )
        if field_size < E9_BULK_MIN_FIELD_SIZE:
            continue
        positive_offsets = [int(item.get("offset") or 0) for item in all_object_fields if int(item.get("offset") or 0) > 0]
        prefix_field_size = min(positive_offsets) if positive_offsets else 0
        layouts.append(
            {
                "object_id": object_id,
                "function": function,
                "function_start": _function_start_from_name(function),
                "object_size": object_size,
                "field_offset": field_offset,
                "field_size": field_size,
                "array_fields": [
                    {
                        "offset": int(item.get("offset") or 0),
                        "size": _effective_array_field_size(item, object_fields),
                    }
                    for item in object_fields
                ],
                "prefix_field_size": prefix_field_size,
                "init_field_size": init_field_size,
                "fields": all_object_fields,
                "object_base_expr": _object_base_expr(obj),
            }
        )
    return layouts


def _heaparg_bulk_candidate_layouts(
    objects: list[dict[str, Any]],
    fields: list[dict[str, Any]],
    array_layouts: list[dict[str, Any]],
    init_field_sizes_by_alloc: dict[int, int] | None = None,
) -> list[dict[str, Any]]:
    init_field_sizes_by_alloc = init_field_sizes_by_alloc or {}
    fields_by_object: dict[str, list[dict[str, Any]]] = {}
    for field in fields:
        if field.get("size") is not None:
            fields_by_object.setdefault(str(field.get("object_id") or ""), []).append(field)

    layouts_by_object = {str(layout.get("object_id") or ""): layout for layout in array_layouts}
    layouts: list[dict[str, Any]] = list(array_layouts)
    for obj in objects:
        object_id = str(obj.get("id") or "")
        function = str(obj.get("function") or "")
        if (not object_id.startswith("heaparg:") or str(obj.get("kind")) != "heap"
                or not function or int(obj.get("source_offset") or 0) > 0):
            continue
        object_size = int(obj.get("size") or 0)
        if object_size <= 0 or object_id in layouts_by_object:
            continue
        object_fields = sorted(fields_by_object.get(object_id, []), key=lambda field: int(field.get("offset") or 0))
        positive_offsets = [int(item.get("offset") or 0) for item in object_fields if int(item.get("offset") or 0) > 0]
        prefix_field_size = min(positive_offsets) if positive_offsets else 0
        layouts.append(
            {
                "object_id": object_id,
                "function": function,
                "function_start": _function_start_from_name(function),
                "object_size": object_size,
                "field_offset": 0,
                "field_size": 0,
                "array_fields": [],
                "prefix_field_size": prefix_field_size,
                "init_field_size": init_field_sizes_by_alloc.get(int(obj.get("allocation_site") or 0)),
                "fields": object_fields,
                "object_base_expr": _object_base_expr(obj),
            }
        )
    return layouts


def _index_heaparg_layouts(layouts: list[dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], dict[int, dict[str, Any]]]:
    by_name: dict[str, dict[str, Any]] = {}
    by_start: dict[int, dict[str, Any]] = {}
    for layout in layouts:
        function = str(layout.get("function") or "")
        if function:
            current = by_name.get(function)
            if current is None or int(layout["object_size"]) > int(current["object_size"]):
                by_name[function] = layout
        function_start = layout.get("function_start")
        if function_start is not None:
            current = by_start.get(int(function_start))
            if current is None or int(layout["object_size"]) > int(current["object_size"]):
                by_start[int(function_start)] = layout
    return by_name, by_start


def _allocation_init_field_sizes(analysis: Path, objects: list[dict[str, Any]]) -> dict[int, int]:
    disasm_path = analysis / "disasm.json"
    if not disasm_path.exists():
        return {}
    disasm = _load_json(disasm_path)
    binary_path = (disasm.get("binary") or {}).get("path")
    plt_targets = _plt_target_map(binary_path)
    if not plt_targets:
        return {}
    heap_sizes = {
        int(obj.get("allocation_site") or 0): int(obj.get("size") or 0)
        for obj in objects
        if str(obj.get("kind")) == "heap" and int(obj.get("allocation_site") or 0) > 0 and int(obj.get("size") or 0) > 0
    }
    if not heap_sizes:
        return {}

    instructions = sorted(disasm.get("instructions", []), key=lambda item: int(item.get("address") or 0))
    regs = _initial_arg_values()
    stack: dict[tuple[str, int], ValueExpr] = {}
    result: dict[int, int] = {}
    function_ranges = _function_ranges(analysis)
    current_function_start: int | None = None
    for instruction in instructions:
        context = _function_for_address(int(instruction.get("address") or 0), function_ranges)
        context_start = int(context["start"]) if context is not None else None
        if context_start != current_function_start:
            regs = _initial_arg_values()
            stack = {}
            current_function_start = context_start
        target = _direct_call_target(instruction)
        routine = plt_targets.get(target or -1)
        if routine == "memset":
            destination = regs.get("rdi")
            size = _value_constant(regs.get("rdx"))
            if destination is not None and destination[0] == "alloc" and size is not None:
                allocation_site = int(destination[1], 16)
                object_size = heap_sizes.get(allocation_site, 0)
                if destination[2] == 0 and E9_BULK_MIN_FIELD_SIZE <= size < object_size:
                    result[allocation_site] = size
        _apply_simple_value_instruction(instruction, regs, stack, plt_targets)
    return result


def _layout_for_function_address(
    function_name: str | None,
    address: int,
    function_ranges: list[dict[str, Any]],
    layouts_by_name: dict[str, dict[str, Any]],
    layouts_by_start: dict[int, dict[str, Any]],
) -> dict[str, Any] | None:
    def near_start_layout(start: int) -> dict[str, Any] | None:
        near = [
            (abs(layout_start - start), layout)
            for layout_start, layout in layouts_by_start.items()
            if abs(layout_start - start) <= 16
        ]
        if not near:
            return None
        return min(near, key=lambda item: (item[0], -int(item[1]["object_size"])))[1]

    if function_name:
        layout = layouts_by_name.get(function_name)
        if layout is not None:
            return layout
        function_start = _function_start_from_name(function_name)
        if function_start is not None:
            layout = layouts_by_start.get(function_start)
            if layout is not None:
                return layout
            layout = near_start_layout(function_start)
            if layout is not None:
                return layout
    context = _function_for_address(address, function_ranges)
    if context is None:
        return None
    layout = layouts_by_name.get(str(context.get("name") or ""))
    if layout is not None:
        return layout
    start = int(context["start"])
    return layouts_by_start.get(start) or near_start_layout(start)


def _instruction_text(instruction: dict[str, Any]) -> str:
    mnemonic = str(instruction.get("mnemonic") or "")
    op_str = str(instruction.get("op_str") or "")
    return f"{mnemonic} {op_str}".strip()


def _direct_call_target(instruction: dict[str, Any]) -> int | None:
    if str(instruction.get("mnemonic") or "") != "call":
        return None
    for operand in instruction.get("operands", []):
        if str(operand.get("kind") or "") == "imm" and operand.get("imm") is not None:
            return int(operand["imm"])
    op_str = str(instruction.get("op_str") or "").strip()
    if op_str.startswith("0x"):
        try:
            return int(op_str, 16)
        except ValueError:
            return None
    return None


def _direct_tail_jump_target(instruction: dict[str, Any]) -> int | None:
    if str(instruction.get("mnemonic") or "") != "jmp":
        return None
    for operand in instruction.get("operands", []):
        if str(operand.get("kind") or "") == "imm" and operand.get("imm") is not None:
            return int(operand["imm"])
    return None


def _initial_arg_values() -> dict[str, ValueExpr]:
    return {reg: ("arg", reg, 0) for reg in ARG_REGS}


def _copy_value(value: ValueExpr | None) -> ValueExpr | None:
    if value is None:
        return None
    return (value[0], value[1], value[2])


def _write_reg(regs: dict[str, ValueExpr], reg: str | None, value: ValueExpr | None) -> None:
    reg = _norm_reg(reg)
    if not reg:
        return
    if value is None:
        regs.pop(reg, None)
    else:
        regs[reg] = _copy_value(value)  # type: ignore[assignment]


def _instruction_value_from_operand(
    operand: dict[str, Any] | None,
    regs: dict[str, ValueExpr],
    stack: dict[tuple[str, int], ValueExpr],
) -> ValueExpr | None:
    reg = _operand_reg(operand)
    if reg:
        return _copy_value(regs.get(reg))
    imm = _operand_imm(operand)
    if imm is not None:
        return ("const", "", imm)
    stack_key = _operand_stack_key(operand)
    if stack_key is not None:
        return _copy_value(stack.get(stack_key))
    return None


def _apply_simple_value_instruction(
    instruction: dict[str, Any],
    regs: dict[str, ValueExpr],
    stack: dict[tuple[str, int], ValueExpr],
    plt_targets: dict[int, str] | None = None,
) -> None:
    mnemonic = str(instruction.get("mnemonic") or "")
    dest = _dest_operand(instruction)
    src = _src_operand(instruction)
    dest_reg = _operand_reg(dest)
    dest_stack = _operand_stack_key(dest)

    if mnemonic == "call":
        target = _direct_call_target(instruction)
        routine = (plt_targets or {}).get(target or -1)
        if routine in {"malloc", "calloc", "realloc", "_Znwm", "operator new"}:
            _write_reg(regs, "rax", ("alloc", f"0x{int(instruction.get('address') or 0):x}", 0))
        return

    if mnemonic == "mov":
        value = _instruction_value_from_operand(src, regs, stack)
        if dest_reg:
            _write_reg(regs, dest_reg, value)
        elif dest_stack is not None:
            if value is None:
                stack.pop(dest_stack, None)
            else:
                stack[dest_stack] = value
        return

    if mnemonic == "lea":
        if dest_reg:
            value = _operand_mem_value(src, regs)
            _write_reg(regs, dest_reg, value)
        return

    if mnemonic in {"add", "sub"} and dest_reg:
        imm = _operand_imm(src)
        current = regs.get(dest_reg)
        if imm is not None and current is not None:
            delta = imm if mnemonic == "add" else -imm
            regs[dest_reg] = (current[0], current[1], current[2] + delta)
        else:
            _write_reg(regs, dest_reg, None)
        return

    if mnemonic == "xor" and dest_reg:
        src_reg = _operand_reg(src)
        if src_reg == dest_reg:
            _write_reg(regs, dest_reg, ("const", "", 0))
        else:
            _write_reg(regs, dest_reg, None)
        return

    if dest_reg and str(dest.get("access") or "") in {"write", "readwrite"}:
        _write_reg(regs, dest_reg, None)
    elif dest_stack is not None and str(dest.get("access") or "") in {"write", "readwrite"}:
        stack.pop(dest_stack, None)


def _emulate_simple_values(
    instructions: list[dict[str, Any]],
    *,
    end_index: int,
    start_address: int | None = None,
    plt_targets: dict[int, str] | None = None,
) -> tuple[dict[str, ValueExpr], dict[tuple[str, int], ValueExpr]]:
    regs = _initial_arg_values()
    stack: dict[tuple[str, int], ValueExpr] = {}
    for instruction in instructions[:end_index]:
        address = int(instruction.get("address") or 0)
        if start_address is not None and address < start_address:
            continue
        _apply_simple_value_instruction(instruction, regs, stack, plt_targets)
    return regs, stack


def _value_static_offset(value: ValueExpr | None, root_reg: str | None) -> int | None:
    root = _norm_reg(root_reg)
    if value is None or value[0] != "arg" or value[1] != root:
        return None
    return int(value[2])


def _value_constant(value: ValueExpr | None) -> int | None:
    if value is None or value[0] != "const":
        return None
    return int(value[2])


def _bulk_call_size_constant(routine: str, regs: dict[str, ValueExpr]) -> int | None:
    if routine == "strcpy":
        return None
    if routine in {"memcpy", "memmove", "memset", "strncpy", "memcpy_chk"}:
        value = _value_constant(regs.get("rdx"))
        if value is not None and value >= 0:
            return value
    return None


def _plt_target_map(binary_path: str | Path | None) -> dict[int, str]:
    if not binary_path:
        return {}
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError:
        return {}

    path = Path(binary_path)
    if not path.exists():
        return {}
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        relocation_section = elf.get_section_by_name(".rela.plt") or elf.get_section_by_name(".rel.plt")
        if relocation_section is None:
            return {}
        linked_section = elf.get_section(relocation_section.header["sh_link"])
        if linked_section is None:
            return {}
        names: list[str] = []
        for relocation in relocation_section.iter_relocations():
            symbol_index = relocation.entry["r_info_sym"]
            if not symbol_index:
                continue
            symbol = linked_section.get_symbol(symbol_index)
            canonical = canonical_import_name(symbol.name)
            names.append(canonical or symbol.name.split("@", 1)[0])
        plt_section = elf.get_section_by_name(".plt.sec")
        if plt_section is not None:
            start = int(plt_section.header["sh_addr"])
        else:
            plt_section = elf.get_section_by_name(".plt")
            if plt_section is None:
                return {}
            start = int(plt_section.header["sh_addr"]) + 16
        return {start + index * 16: name for index, name in enumerate(names) if name}


def _heaparg_indexed_fallback_points(
    analysis: Path,
    layouts_by_name: dict[str, dict[str, Any]],
    layouts_by_start: dict[int, dict[str, Any]],
    function_ranges: list[dict[str, Any]],
    seen_addresses: set[int],
) -> list[E9CallCheckPoint]:
    disasm_path = analysis / "disasm.json"
    if not disasm_path.exists():
        return []
    disasm = _load_json(disasm_path)
    points: list[E9CallCheckPoint] = []
    for instruction in disasm.get("instructions", []):
        address = int(instruction.get("address") or 0)
        if address <= 0 or address in seen_addresses:
            continue
        if str(instruction.get("mnemonic") or "") == "lea":
            continue
        if not instruction.get("mem_index"):
            continue
        if not bool(instruction.get("reads_memory")) and not bool(instruction.get("writes_memory")):
            continue
        access_size = int(instruction.get("access_size") or 0)
        if access_size <= 0:
            continue
        mem_base = str(instruction.get("mem_base") or "")
        if mem_base in {"rbp", "rsp", "ebp", "esp"}:
            continue
        layout = _layout_for_function_address(
            str(instruction.get("function") or "") or None,
            address,
            function_ranges,
            layouts_by_name,
            layouts_by_start,
        )
        if layout is None:
            continue
        field_offset = int(layout["field_offset"])
        mem_disp = int(instruction.get("mem_disp") or 0)
        if field_offset != 0 and mem_disp != field_offset:
            continue
        operation = "store" if bool(instruction.get("writes_memory")) else "load"
        trap = TrapPatchPoint(
            address=address,
            file_offset=0,
            instruction_size=int(instruction.get("size") or 1),
            access_size=access_size,
            operation=operation,
            base_reg=mem_base or "none",
            index_reg=str(instruction.get("mem_index") or "none"),
            scale=int(instruction.get("mem_scale") or 1),
            disp=mem_disp,
            imm=0,
            value_reg="none",
            target_reg="none",
            site=f"e9_heaparg_indexed_0x{address:x}",
            instruction=_instruction_text(instruction),
            reason="heaparg indexed array access selected by function-address fallback",
        )
        points.append(
            E9CallCheckPoint(
                trap_point=trap,
                object_size=int(layout["object_size"]),
                field_offset=field_offset,
                field_size=int(layout["field_size"]),
                helper=_safe_name("boasan_e9_check", address, len(seen_addresses) + len(points)),
                asm=_instruction_text(instruction),
                object_base_expr=str(layout["object_base_expr"]),
            )
        )
        seen_addresses.add(address)
    return points


def _infer_advanced_index_field_size(layout: dict[str, Any], stride: int) -> int:
    object_size = int(layout.get("object_size") or 0)
    if stride not in {8, 16, 32} or object_size <= stride:
        return 0
    fields = sorted(layout.get("fields") or [], key=lambda field: int(field.get("offset") or 0))
    field_offsets = {int(field.get("offset") or 0) for field in fields}
    # Require element-subfield evidence at the beginning of the object. This
    # keeps the heuristic focused on optimized array-of-struct prefixes where
    # the compiler advanced the object pointer before fixed member loads.
    if not fields or 0 not in field_offsets or (stride >= 16 and (stride // 2) not in field_offsets):
        return 0

    tail_offsets = [
        offset
        for offset in field_offsets
        if offset >= object_size - stride and offset < object_size and offset % stride == 0
    ]
    if tail_offsets:
        tail_start = min(tail_offsets)
        if tail_start % (2 * stride) == 0:
            return tail_start // 2

    tail_start = object_size - stride
    if tail_start >= stride * 2 and tail_start % (2 * stride) == 0:
        return tail_start // 2
    return 0


def _reset_scaled_reg(scaled_regs: dict[str, tuple[str, int]], reg: str | None) -> None:
    if not reg:
        return
    scaled_regs.pop(reg, None)


def _heaparg_advanced_index_fallback_points(
    analysis: Path,
    layouts_by_name: dict[str, dict[str, Any]],
    layouts_by_start: dict[int, dict[str, Any]],
    function_ranges: list[dict[str, Any]],
    seen_addresses: set[int],
) -> list[E9CallCheckPoint]:
    disasm_path = analysis / "disasm.json"
    if not disasm_path.exists() or not function_ranges:
        return []
    disasm = _load_json(disasm_path)
    instructions = sorted(disasm.get("instructions", []), key=lambda item: int(item.get("address") or 0))
    points: list[E9CallCheckPoint] = []

    for context in function_ranges:
        function_name = str(context.get("name") or "")
        function_start = int(context.get("start") or 0)
        function_end = int(context.get("end") or 0)
        layout = _layout_for_function_address(
            function_name or None,
            function_start,
            function_ranges,
            layouts_by_name,
            layouts_by_start,
        )
        if layout is None:
            continue
        root_reg = _heaparg_register(str(layout.get("object_id") or "")) or _norm_reg(str(layout.get("object_base_expr") or ""))
        if not root_reg:
            continue
        scaled_regs: dict[str, tuple[str, int]] = {}
        advanced_base: tuple[str, int] | None = None

        for instruction in instructions:
            address = int(instruction.get("address") or 0)
            if not (function_start <= address < function_end):
                continue
            if address in seen_addresses:
                continue
            mnemonic = str(instruction.get("mnemonic") or "")
            dest = _dest_operand(instruction)
            src = _src_operand(instruction)
            dest_reg = _operand_reg(dest)
            src_reg = _operand_reg(src)

            if (
                advanced_base is not None
                and bool(instruction.get("reads_memory"))
                and not bool(instruction.get("writes_memory"))
                and _norm_reg(str(instruction.get("mem_base") or "")) == root_reg
                and not instruction.get("mem_index")
            ):
                mem_disp = int(instruction.get("mem_disp") or 0)
                access_size = int(instruction.get("access_size") or 0)
                index_reg, stride = advanced_base
                field_size = _infer_advanced_index_field_size(layout, stride)
                if (
                    field_size >= E9_BULK_MIN_FIELD_SIZE
                    and 0 <= mem_disp < stride
                    and 0 < access_size <= stride - mem_disp
                    and field_size < int(layout["object_size"])
                ):
                    trap = TrapPatchPoint(
                        address=address,
                        file_offset=0,
                        instruction_size=int(instruction.get("size") or 1),
                        access_size=access_size,
                        operation="load",
                        base_reg=root_reg,
                        index_reg="none",
                        scale=1,
                        disp=mem_disp,
                        imm=0,
                        value_reg="none",
                        target_reg="none",
                        site=f"e9_heaparg_advanced_index_0x{address:x}",
                        instruction=_instruction_text(instruction),
                        reason=(
                            "heaparg optimized array-of-struct access selected after "
                            f"{root_reg} += {index_reg} stride {stride}"
                        ),
                    )
                    points.append(
                        E9CallCheckPoint(
                            trap_point=trap,
                            object_size=int(layout["object_size"]),
                            field_offset=0,
                            field_size=field_size,
                            helper=_safe_name("boasan_e9_check", address, len(seen_addresses) + len(points)),
                            asm=_instruction_text(instruction),
                            object_base_expr=root_reg,
                            object_base_adjust_expr=index_reg,
                        )
                    )
                    seen_addresses.add(address)
                    break

            if mnemonic in {"movsxd", "movsx", "movslq"} and dest_reg and src_reg:
                scaled_regs[dest_reg] = (src_reg, 1)
                if dest_reg == root_reg:
                    advanced_base = None
                continue
            if mnemonic == "mov" and dest_reg:
                if src_reg in ARG_REGS:
                    scaled_regs[dest_reg] = (src_reg, 1)
                else:
                    _reset_scaled_reg(scaled_regs, dest_reg)
                if dest_reg == root_reg:
                    advanced_base = None
                continue
            if mnemonic in {"shl", "sal"} and dest_reg:
                shift = _operand_imm(src)
                current = scaled_regs.get(dest_reg)
                if current is not None and shift is not None and 0 <= shift <= 5:
                    scaled_regs[dest_reg] = (current[0], current[1] * (1 << shift))
                else:
                    _reset_scaled_reg(scaled_regs, dest_reg)
                continue
            if mnemonic == "imul" and dest_reg:
                imm = _operand_imm(_src_operand(instruction, 2))
                current = scaled_regs.get(dest_reg)
                if current is not None and imm is not None and imm > 0:
                    scaled_regs[dest_reg] = (current[0], current[1] * imm)
                else:
                    _reset_scaled_reg(scaled_regs, dest_reg)
                continue
            if mnemonic == "add" and dest_reg == root_reg and src_reg in scaled_regs:
                _arg_reg, stride = scaled_regs[src_reg]
                if stride in {8, 16, 32}:
                    advanced_base = (src_reg, stride)
                continue

            if dest_reg:
                _reset_scaled_reg(scaled_regs, dest_reg)
                if dest_reg == root_reg and mnemonic not in {"cmp", "test"}:
                    advanced_base = None
    return points


def _heaparg_linear_load_fallback_points(
    analysis: Path,
    layouts: list[dict[str, Any]],
    function_ranges: list[dict[str, Any]],
    seen_addresses: set[int],
) -> list[E9CallCheckPoint]:
    disasm_path = analysis / "disasm.json"
    if not disasm_path.exists():
        return []
    disasm = _load_json(disasm_path)
    instructions = sorted(disasm.get("instructions", []), key=lambda item: int(item.get("address") or 0))
    points: list[E9CallCheckPoint] = []
    for layout in layouts:
        array_fields = [
            field
            for field in sorted(layout.get("array_fields") or [], key=lambda item: int(item.get("offset") or 0))
            if int(field.get("size") or 0) >= E9_BULK_MIN_FIELD_SIZE
        ]
        if len(array_fields) < 2:
            continue
        if int(array_fields[0].get("offset") or 0) != 0:
            continue
        if int(array_fields[1].get("offset") or 0) - int(array_fields[0].get("offset") or 0) > 16:
            continue
        function_start = layout.get("function_start")
        contexts: list[dict[str, Any]] = []
        if function_start is not None:
            contexts = [
                item
                for item in function_ranges
                if int(item["start"]) <= int(function_start) < int(item["end"])
                or abs(int(item["start"]) - int(function_start)) <= 16
            ]
            contexts.sort(
                key=lambda item: (
                    int(item["end"]) - int(item["start"]) < 16,
                    abs(int(item["start"]) - int(function_start)),
                    -(int(item["end"]) - int(item["start"])),
                )
            )
        if not contexts:
            continue
        candidates: list[dict[str, Any]] = []
        for context in contexts:
            candidates = []
            for instruction in instructions:
                address = int(instruction.get("address") or 0)
                if address in seen_addresses:
                    continue
                if not (int(context["start"]) <= address < int(context["end"])):
                    continue
                if not bool(instruction.get("reads_memory")) or bool(instruction.get("writes_memory")):
                    continue
                if str(instruction.get("mnemonic") or "") != "mov":
                    continue
                mem_base = str(instruction.get("mem_base") or "")
                if not mem_base or mem_base in {"rbp", "rsp", "ebp", "esp", "rip"}:
                    continue
                if instruction.get("mem_index") or int(instruction.get("mem_disp") or 0) != 0:
                    continue
                access_size = int(instruction.get("access_size") or 0)
                if access_size not in {1, 2, 4, 8}:
                    continue
                candidates.append(instruction)
            if candidates:
                break
        if not candidates:
            continue
        for field, instruction in zip(array_fields, candidates):
            address = int(instruction.get("address") or 0)
            field_offset = int(field.get("offset") or 0)
            field_size = int(field.get("size") or 0)
            trap = TrapPatchPoint(
                address=address,
                file_offset=0,
                instruction_size=int(instruction.get("size") or 1),
                access_size=int(instruction.get("access_size") or 0),
                operation="load",
                base_reg=str(instruction.get("mem_base") or "none"),
                index_reg="none",
                scale=1,
                disp=0,
                imm=0,
                value_reg="none",
                target_reg="none",
                site=f"e9_heaparg_linear_0x{address:x}",
                instruction=_instruction_text(instruction),
                reason="heaparg linear array load selected by function-address fallback",
            )
            points.append(
                E9CallCheckPoint(
                    trap_point=trap,
                    object_size=int(layout["object_size"]),
                    field_offset=field_offset,
                    field_size=field_size,
                    helper=_safe_name("boasan_e9_check", address, len(seen_addresses) + len(points)),
                    asm=_instruction_text(instruction),
                    object_base_expr=str(layout["object_base_expr"]),
                )
            )
            seen_addresses.add(address)
    return points


def _infer_heaparg_bulk_field_size(
    layout: dict[str, Any],
    *,
    field_offset: int,
    routine: str,
    size_const: int | None,
    sibling_offsets: set[int],
) -> int:
    object_size = int(layout.get("object_size") or 0)
    fields = sorted(layout.get("fields") or [], key=lambda field: int(field.get("offset") or 0))
    exact_fields = [field for field in fields if int(field.get("offset") or 0) == field_offset]
    if exact_fields:
        field = exact_fields[0]
        if str(field.get("kind") or "") == "array":
            return _effective_array_field_size(field, exact_fields)
        return int(field.get("size") or 0)

    if routine != "strcpy" and size_const is not None:
        remaining = object_size - field_offset
        if E9_BULK_MIN_FIELD_SIZE <= size_const <= remaining:
            return int(size_const)

    next_offsets = sorted(offset for offset in sibling_offsets if offset > field_offset)
    if next_offsets:
        return int(next_offsets[0] - field_offset)

    positive_field_offsets = [int(field.get("offset") or 0) for field in fields if int(field.get("offset") or 0) > field_offset]
    if positive_field_offsets:
        return min(positive_field_offsets) - field_offset

    init_field_size = int(layout.get("init_field_size") or 0)
    if field_offset == 0 and E9_BULK_MIN_FIELD_SIZE <= init_field_size < object_size:
        return init_field_size

    return 0


def _heaparg_plt_bulk_fallback_points(
    analysis: Path,
    layouts_by_name: dict[str, dict[str, Any]],
    layouts_by_start: dict[int, dict[str, Any]],
    function_ranges: list[dict[str, Any]],
    seen_addresses: set[int],
) -> list[E9BulkCheckPoint]:
    disasm_path = analysis / "disasm.json"
    if not disasm_path.exists():
        return []
    disasm = _load_json(disasm_path)
    binary_path = (disasm.get("binary") or {}).get("path")
    plt_targets = _plt_target_map(binary_path)
    if not plt_targets:
        return []

    instructions = sorted(disasm.get("instructions", []), key=lambda item: int(item.get("address") or 0))
    call_candidates: list[dict[str, Any]] = []
    offsets_by_layout_function: dict[tuple[str, str], set[int]] = {}
    for index, instruction in enumerate(instructions):
        address = int(instruction.get("address") or 0)
        if address <= 0 or address in seen_addresses:
            continue
        target = _direct_call_target(instruction) or _direct_tail_jump_target(instruction)
        if target is None:
            continue
        routine = plt_targets.get(target)
        if routine not in BULK_WRITE_ROUTINES:
            continue
        layout = _layout_for_function_address(
            str(instruction.get("function") or "") or None,
            address,
            function_ranges,
            layouts_by_name,
            layouts_by_start,
        )
        if layout is None:
            continue
        context = _function_for_address(address, function_ranges)
        start_address = int(context["start"]) if context is not None else None
        regs, _stack = _emulate_simple_values(
            instructions,
            end_index=index,
            start_address=start_address,
            plt_targets=plt_targets,
        )
        root_reg = _heaparg_register(str(layout.get("object_id") or "")) or str(layout.get("object_base_expr") or "")
        field_offset = _value_static_offset(regs.get("rdi"), root_reg)
        if field_offset is None or field_offset < 0:
            continue
        size_const = _bulk_call_size_constant(routine, regs)
        key = (str(layout.get("object_id") or ""), str(layout.get("function") or ""))
        offsets_by_layout_function.setdefault(key, set()).add(field_offset)
        call_candidates.append(
            {
                "instruction": instruction,
                "routine": routine,
                "layout": layout,
                "field_offset": field_offset,
                "size_const": size_const,
                "key": key,
            }
        )

    points: list[E9BulkCheckPoint] = []
    for candidate in call_candidates:
        instruction = candidate["instruction"]
        address = int(instruction.get("address") or 0)
        if address in seen_addresses:
            continue
        layout = candidate["layout"]
        routine = str(candidate["routine"])
        object_size = int(layout["object_size"])
        field_offset = int(candidate["field_offset"])
        field_size = _infer_heaparg_bulk_field_size(
            layout,
            field_offset=field_offset,
            routine=routine,
            size_const=candidate.get("size_const"),
            sibling_offsets=offsets_by_layout_function.get(candidate["key"], set()),
        )
        if field_size < E9_BULK_MIN_FIELD_SIZE or field_offset + field_size > object_size:
            continue
        if field_offset == 0 and field_size >= object_size:
            continue
        points.append(
            E9BulkCheckPoint(
                instr_addr=address,
                object_size=object_size,
                field_offset=field_offset,
                field_size=field_size,
                access_size=0,
                helper=_safe_name("boasan_e9_bulk", address, len(seen_addresses) + len(points)),
                asm=_instruction_text(instruction),
                routine=routine,
                pointer_expr="rdi",
                size_expr="rsi" if routine == "strcpy" else "rdx",
                source_expr="rsi" if routine in {"memcpy", "memmove", "strcpy", "strncpy", "memcpy_chk"} else "NULL",
                reason=(
                    f"{routine} PLT bulk write to heap argument field "
                    f"+0x{field_offset:x} via rdi in {layout['function']}"
                ),
                object_base_expr="rdi",
                object_base_adjust=field_offset,
            )
        )
        seen_addresses.add(address)
    return points


def collect_e9_call_check_points(binary: str | Path, analysis_dir: str | Path) -> tuple[list[E9CallCheckPoint], list[dict[str, Any]]]:
    analysis = Path(analysis_dir)
    accesses = _load_json(analysis / "accesses.json").get("accesses", [])
    fields = _load_json(analysis / "fields.json").get("fields", [])
    objects = _load_json(analysis / "objects.json").get("objects", [])
    function_ranges = _function_ranges(analysis)
    init_field_sizes_by_alloc = _allocation_init_field_sizes(analysis, objects)
    heaparg_layouts = _heaparg_array_layouts(objects, fields, init_field_sizes_by_alloc)
    heaparg_by_name, heaparg_by_start = _index_heaparg_layouts(heaparg_layouts)
    heaparg_generic_layouts = _heaparg_bulk_candidate_layouts(
        objects,
        fields,
        heaparg_layouts,
        init_field_sizes_by_alloc,
    )
    heaparg_generic_by_name, heaparg_generic_by_start = _index_heaparg_layouts(heaparg_generic_layouts)
    fields_by_object_offset = {
        (str(field.get("object_id")), int(field.get("offset") or 0)): field
        for field in fields
        if field.get("size") is not None
    }
    fields_by_object: dict[str, list[dict[str, Any]]] = {}
    for field in fields:
        fields_by_object.setdefault(str(field.get("object_id")), []).append(field)
    objects_by_id = {str(obj.get("id")): obj for obj in objects}
    trap_points, trap_skipped = collect_trap_patch_points(binary, analysis)
    trap_by_addr = {point.address: point for point in trap_points}

    points: list[E9CallCheckPoint] = []
    skipped: list[dict[str, Any]] = list(trap_skipped)
    for access in accesses:
        address = int(access.get("instr_addr") or access.get("address") or 0)
        trap = trap_by_addr.get(address)
        if trap is None:
            continue
        object_id = str(access.get("object_id") or "")
        field_offset = int(access.get("static_offset") or access.get("normalized_offset") or 0)
        field = next((candidate for candidate in fields_by_object.get(object_id, [])
                      if f"{object_id}:field_{int(candidate.get('offset') or 0):x}" == access.get("field_id")), None)
        if field is None:
            field = fields_by_object_offset.get((object_id, field_offset))
        if field is not None:
            field_offset = int(field.get("offset") or 0)
        obj = objects_by_id.get(object_id)
        if field is None or obj is None:
            skipped.append({"address": address, "reason": "missing object/field layout for E9 call helper"})
            continue
        if str(obj.get("kind")) != "heap":
            skipped.append({"address": address, "reason": "E9 call helper currently supports heap object bases only"})
            continue
        has_provenance = "live_base_reg" in access
        live_base = access.get("live_base_reg")
        stack_disp = access.get("live_base_stack_disp")
        if (has_provenance and not live_base and stack_disp is None) or (not has_provenance and not _has_reliable_object_base(obj, trap)):
            skipped.append({"address": address, "reason": "computed-address access lacks a reliable object base expression"})
            continue
        object_size = int(obj.get("size") or 0)
        field_size = _effective_array_field_size(field, fields_by_object.get(object_id, []))
        if object_size <= 0 or field_size <= 0:
            skipped.append({"address": address, "reason": "missing concrete object or field size"})
            continue
        if has_provenance and field_offset + field_size >= object_size:
            skipped.append({"address": address, "reason": "allocation-tail region has no intra-object successor"})
            continue
        points.append(
            E9CallCheckPoint(
                trap_point=trap,
                object_size=object_size,
                field_offset=field_offset,
                field_size=field_size,
                helper=_safe_name("boasan_e9_check", address, len(points)),
                asm=str(access.get("instruction") or ""),
                object_base_expr=str(live_base) if live_base else "rbp" if stack_disp is not None else _object_base_expr(obj, trap.base_reg),
                object_base_adjust_expr=str(access["live_base_offset"]) if live_base and access.get("live_base_offset") else None,
                object_base_stack_disp=stack_disp,
            )
        )
    seen_addresses = {point.trap_point.address for point in points}
    points.extend(
        _heaparg_indexed_fallback_points(
            analysis,
            heaparg_by_name,
            heaparg_by_start,
            function_ranges,
            seen_addresses,
        )
    )
    points.extend(
        _heaparg_advanced_index_fallback_points(
            analysis,
            heaparg_generic_by_name,
            heaparg_generic_by_start,
            function_ranges,
            seen_addresses,
        )
    )
    points.extend(_heaparg_linear_load_fallback_points(analysis, heaparg_layouts, function_ranges, seen_addresses))
    return points, skipped


def collect_e9_bulk_check_points(analysis_dir: str | Path) -> tuple[list[E9BulkCheckPoint], list[dict[str, Any]]]:
    analysis = Path(analysis_dir)
    accesses = _load_json(analysis / "accesses.json").get("accesses", [])
    fields = _load_json(analysis / "fields.json").get("fields", [])
    objects = _load_json(analysis / "objects.json").get("objects", [])
    fields_by_id = {
        f"{field.get('object_id')}:field_{int(field.get('offset') or 0):x}": field
        for field in fields
        if field.get("size") is not None
    }
    fields_by_object_offset = {
        (str(field.get("object_id")), int(field.get("offset") or 0)): field
        for field in fields
        if field.get("size") is not None
    }
    objects_by_id = {str(obj.get("id")): obj for obj in objects}
    function_ranges = _function_ranges(analysis)
    init_field_sizes_by_alloc = _allocation_init_field_sizes(analysis, objects)
    heaparg_layouts = _heaparg_array_layouts(objects, fields, init_field_sizes_by_alloc)
    heaparg_by_name, heaparg_by_start = _index_heaparg_layouts(heaparg_layouts)
    heaparg_bulk_layouts = _heaparg_bulk_candidate_layouts(
        objects,
        fields,
        heaparg_layouts,
        init_field_sizes_by_alloc,
    )
    heaparg_bulk_by_name, heaparg_bulk_by_start = _index_heaparg_layouts(heaparg_bulk_layouts)

    points: list[E9BulkCheckPoint] = []
    skipped: list[dict[str, Any]] = []
    seen_addresses: set[int] = set()
    for access in accesses:
        address = int(access.get("instr_addr") or access.get("address") or 0)
        if address in seen_addresses:
            continue
        routine = _routine_from_access(access)
        if routine is None:
            continue
        if not bool(access.get("is_write")) and not access.get("live_base_reg"):
            function = str(access.get("symbol") or "")
            layout = _layout_for_function_address(function, address, function_ranges, heaparg_by_name, heaparg_by_start)
            size_expr = _bulk_size_expr(routine, access)
            if layout is not None and size_expr is not None and routine in {"memcpy", "memmove", "memset", "strncpy", "strcpy", "memcpy_chk"}:
                points.append(
                    E9BulkCheckPoint(
                        instr_addr=address,
                        object_size=layout["object_size"],
                        field_offset=layout["field_offset"],
                        field_size=layout["field_size"],
                        access_size=int(access.get("access_size") or 0),
                        helper=_safe_name("boasan_e9_bulk", address, len(points)),
                        asm=str(access.get("instruction") or ""),
                        routine=routine,
                        pointer_expr="rdi",
                        size_expr=size_expr,
                        source_expr=_bulk_source_expr(routine, access),
                        reason=f"{routine} bulk write to heap argument field via rdi in {layout['function']}",
                    )
                )
                seen_addresses.add(address)
                continue
            skipped.append({"address": address, "reason": "bulk E9 MVP checks destination/write field accesses only"})
            continue
        object_id = str(access.get("object_id") or "")
        obj = objects_by_id.get(object_id)
        if obj is None or str(obj.get("kind")) != "heap":
            skipped.append({"address": address, "reason": "bulk E9 MVP supports heap objects only"})
            continue
        field_offset = int(access.get("static_offset") or access.get("normalized_offset") or 0)
        field = fields_by_id.get(str(access.get("field_id") or "")) or fields_by_object_offset.get((object_id, field_offset))
        if field is None:
            skipped.append({"address": address, "reason": "missing field layout for bulk E9 helper"})
            continue
        object_size = int(obj.get("size") or 0)
        field_size = int(field.get("size") or 0)
        field_offset = int(field.get("offset") or 0)
        if float(field.get("confidence", 1.0)) < 0.8:
            skipped.append({"address": address, "reason": "ambiguous bulk field boundary"})
            continue
        if object_id.startswith("heaparg:"):
            field_size = _repair_prefix_field_size_from_init(
                field_offset=field_offset,
                field_size=field_size,
                object_size=object_size,
                init_field_size=init_field_sizes_by_alloc.get(int(obj.get("allocation_site") or 0)),
            )
        if object_size <= 0 or field_size <= 0:
            skipped.append({"address": address, "reason": "missing concrete object or field size"})
            continue
        if field_size < E9_BULK_MIN_FIELD_SIZE:
            skipped.append({"address": address, "reason": "bulk E9 field size below minimum confidence threshold"})
            continue
        pointer_expr = _bulk_pointer_expr(access, routine)
        size_expr = _bulk_size_expr(routine, access)
        if pointer_expr is None or size_expr is None:
            skipped.append({"address": address, "reason": f"unsupported bulk argument form for {routine}"})
            continue
        if "live_base_reg" in access and not access.get("live_base_reg"):
            skipped.append({"address": address, "reason": "no live object base for bulk check"})
            continue
        if "live_base_reg" in access and field_offset + field_size >= object_size:
            skipped.append({"address": address, "reason": "allocation-tail region has no intra-object successor"})
            continue
        points.append(
            E9BulkCheckPoint(
                instr_addr=address,
                object_size=object_size,
                field_offset=field_offset,
                field_size=field_size,
                access_size=int(access.get("access_size") or 0),
                helper=_safe_name("boasan_e9_bulk", address, len(points)),
                asm=str(access.get("instruction") or ""),
                routine=routine,
                pointer_expr=pointer_expr,
                size_expr=size_expr,
                source_expr=_bulk_source_expr(routine, access),
                reason=str(access.get("reason") or f"{routine} bulk field access"),
                object_base_expr=access.get("live_base_reg"),
                object_base_adjust=int(access.get("live_base_offset") or 0),
            )
        )
        seen_addresses.add(address)
    points.extend(
        _heaparg_plt_bulk_fallback_points(
            analysis,
            heaparg_bulk_by_name,
            heaparg_bulk_by_start,
            function_ranges,
            seen_addresses,
        )
    )
    if any("live_base_reg" in access for access in accesses):
        for point in points:
            if not point.object_base_expr:
                skipped.append({"address": point.instr_addr, "reason": "bulk fallback lacks a live object base; access-address caching is not used"})
        points = [point for point in points if point.object_base_expr]
    return points, skipped


def build_e9_call_check_rules(points: list[E9CallCheckPoint], *, module_name: str = "boasan_e9_checks") -> list[E9PatchRule]:
    rules: list[E9PatchRule] = []
    for point in points:
        trap = point.trap_point
        if point.object_base_stack_disp is not None:
            patch = f"{point.helper}((static)addr, rbp, &mem[0], mem[0].size, asm)@{module_name}"
            args = [
                f"object_size={point.object_size}",
                f"field_offset={point.field_offset}",
                f"field_size={point.field_size}",
                f"access_size={trap.access_size}",
                f"base_stack_disp={point.object_base_stack_disp}",
            ]
        elif point.object_base_adjust_expr:
            patch = (
                f"{point.helper}((static)addr, {point.object_base_expr}, "
                f"{point.object_base_adjust_expr}, &mem[0], mem[0].size, asm)@{module_name}"
            )
            args = [
                f"object_size={point.object_size}",
                f"field_offset={point.field_offset}",
                f"field_size={point.field_size}",
                f"access_size={trap.access_size}",
                f"base_adjust={point.object_base_adjust_expr}",
            ]
        else:
            patch = f"{point.helper}((static)addr, {point.object_base_expr}, &mem[0], mem[0].size, asm)@{module_name}"
            args = [
                f"object_size={point.object_size}",
                f"field_offset={point.field_offset}",
                f"field_size={point.field_size}",
                f"access_size={trap.access_size}",
            ]
        rules.append(
            E9PatchRule(
                instr_addr=trap.address,
                match=f"addr == 0x{trap.address:x}",
                patch=patch,
                helper=point.helper,
                kind="e9_call_field_check",
                before_or_after="before",
                runtime_call="boasan_e9_call_check",
                args=args,
                reason=trap.reason,
                mode="helper-call",
                support_level="e9_call_helper",
            )
        )
    return rules


def build_e9_bulk_check_rules(points: list[E9BulkCheckPoint], *, module_name: str = "boasan_e9_checks") -> list[E9PatchRule]:
    rules: list[E9PatchRule] = []
    for point in points:
        base_args = f", {point.object_base_expr}, {point.object_base_adjust}" if point.object_base_expr else ""
        rules.append(
            E9PatchRule(
                instr_addr=point.instr_addr,
                match=f"addr == 0x{point.instr_addr:x}",
                patch=f"{point.helper}((static)addr{base_args}, {point.pointer_expr}, {point.size_expr}, asm)@{module_name}",
                helper=point.helper,
                kind="e9_call_bulk_check",
                before_or_after="before",
                runtime_call="boasan_e9_bulk_check",
                args=[
                    f"object_size={point.object_size}",
                    f"field_offset={point.field_offset}",
                    f"field_size={point.field_size}",
                    f"routine={point.routine}",
                    f"size_expr={point.size_expr}",
                ],
                reason=point.reason,
                mode="helper-call",
                support_level="e9_bulk_call_helper_mvp",
            )
        )
    return rules


def render_e9_call_helper_c(
    points: list[E9CallCheckPoint],
    *,
    e9_stdlib: str,
    bulk_points: list[E9BulkCheckPoint] | None = None,
) -> str:
    bulk_points = bulk_points or []
    lines = [
        "/* BOASan E9Patch field-check helper. */",
        f"#include \"{e9_stdlib}\"",
        "",
        "static bool boasan_range_inside(uintptr_t start, size_t size, uintptr_t bound_start, size_t bound_size)",
        "{",
        "    if (start < bound_start)",
        "        return false;",
        "    uintptr_t offset = start - bound_start;",
        "    if (offset > bound_size)",
        "        return false;",
        "    return size <= bound_size - offset;",
        "}",
        "",
        "static void boasan_e9_report(const void *loc, const void *base, size_t object_size,",
        "                             size_t field_offset, size_t field_size, const void *addr,",
        "                             size_t access_size, const char *asm_text)",
        "{",
        "    fprintf(stderr, \"=================================================================\\n\");",
        "    fprintf(stderr, \"BOASan: intra-object overflow\\n\");",
        "    fprintf(stderr, \"  object base:  %p\\n\", base);",
        "    fprintf(stderr, \"  object size:  %zu\\n\", object_size);",
        "    fprintf(stderr, \"  field offset: %zu\\n\", field_offset);",
        "    fprintf(stderr, \"  field size:   %zu\\n\", field_size);",
        "    fprintf(stderr, \"  access addr:  %p\\n\", addr);",
        "    fprintf(stderr, \"  access size:  %zu\\n\", access_size);",
        "    fprintf(stderr, \"  access type:  read/write\\n\");",
        "    fprintf(stderr, \"  site:         %p\\n\", loc);",
        "    fprintf(stderr, \"  asm:          %s\\n\", asm_text);",
        "    fprintf(stderr, \"=================================================================\\n\");",
        "    abort();",
        "}",
        "",
        "static size_t boasan_e9_strlen(const char *text)",
        "{",
        "    size_t length = 0;",
        "    if (text == NULL)",
        "        return 0;",
        "    while (text[length] != '\\0')",
        "        length++;",
        "    return length;",
        "}",
        "",
    ]
    for point in points:
        if point.object_base_stack_disp is not None:
            lines.extend(
                [
                    f"void {point.helper}(const void *loc, const void *frame, const void *addr, size_t access_size, const char *asm_text)",
                    "{",
                    f"    const size_t object_size = {point.object_size}ull;",
                    f"    const size_t field_offset = {point.field_offset}ull;",
                    f"    const size_t field_size = {point.field_size}ull;",
                    f"    uintptr_t object_base = *(const uintptr_t *)((uintptr_t)frame + (intptr_t){point.object_base_stack_disp});",
                    "    uintptr_t access_addr = (uintptr_t)addr;",
                    "    uintptr_t field_base = object_base + field_offset;",
                    "    if (!boasan_range_inside(access_addr, access_size, object_base, object_size) ||",
                    "        !boasan_range_inside(access_addr, access_size, field_base, field_size))",
                    "        boasan_e9_report(loc, (const void *)object_base, object_size, field_offset, field_size, addr, access_size, asm_text);",
                    "}",
                    "",
                ]
            )
        elif point.object_base_adjust_expr:
            lines.extend(
                [
                    f"void {point.helper}(const void *loc, const void *base, uintptr_t base_adjust, const void *addr, size_t access_size, const char *asm_text)",
                    "{",
                    f"    const size_t object_size = {point.object_size}ull;",
                    f"    const size_t field_offset = {point.field_offset}ull;",
                    f"    const size_t field_size = {point.field_size}ull;",
                    "    uintptr_t object_base = (uintptr_t)base - base_adjust;",
                    "    uintptr_t access_addr = (uintptr_t)addr;",
                    "    uintptr_t field_base = object_base + field_offset;",
                    "    if (!boasan_range_inside(access_addr, access_size, object_base, object_size) ||",
                    "        !boasan_range_inside(access_addr, access_size, field_base, field_size))",
                    "        boasan_e9_report(loc, (const void *)object_base, object_size, field_offset, field_size, addr, access_size, asm_text);",
                    "}",
                    "",
                ]
            )
        else:
            lines.extend(
                [
                    f"void {point.helper}(const void *loc, const void *base, const void *addr, size_t access_size, const char *asm_text)",
                    "{",
                    f"    const size_t object_size = {point.object_size}ull;",
                    f"    const size_t field_offset = {point.field_offset}ull;",
                    f"    const size_t field_size = {point.field_size}ull;",
                    "    uintptr_t object_base = (uintptr_t)base;",
                    "    uintptr_t access_addr = (uintptr_t)addr;",
                    "    uintptr_t field_base = object_base + field_offset;",
                    "    if (!boasan_range_inside(access_addr, access_size, object_base, object_size) ||",
                    "        !boasan_range_inside(access_addr, access_size, field_base, field_size))",
                    "        boasan_e9_report(loc, base, object_size, field_offset, field_size, addr, access_size, asm_text);",
                    "}",
                    "",
                ]
            )
    for point in bulk_points:
        if point.object_base_expr:
            lines.extend([
                f"void {point.helper}(const void *loc, const void *base, uintptr_t adjust, const void *addr, size_t size_or_src, const char *asm_text)",
                "{",
                f"    const size_t object_size = {point.object_size}ull;",
                f"    const size_t field_offset = {point.field_offset}ull;",
                f"    const size_t field_size = {point.field_size}ull;",
                "    uintptr_t object_base = (uintptr_t)base - adjust;",
                "    uintptr_t field_base = object_base + field_offset;",
                "    uintptr_t access_addr = (uintptr_t)addr;",
                "    size_t access_size = boasan_e9_strlen((const char *)size_or_src) + 1;" if point.routine == "strcpy" else "    size_t access_size = size_or_src;",
                "    if (access_addr == object_base && access_size == object_size) return;",
                "    if (!boasan_range_inside(access_addr, access_size, object_base, object_size) ||",
                "        !boasan_range_inside(access_addr, access_size, field_base, field_size))",
                "        boasan_e9_report(loc, (const void *)object_base, object_size, field_offset, field_size, addr, access_size, asm_text);",
                "}", "",
            ])
            continue
        state_object = f"{point.helper}_object_base"
        state_field = f"{point.helper}_field_base"
        lines.extend(
            [
                f"static uintptr_t {state_object};",
                f"static uintptr_t {state_field};",
                "",
                f"void {point.helper}(const void *loc, const void *addr, size_t size_or_src, const char *asm_text)",
                "{",
                f"    const size_t object_size = {point.object_size}ull;",
                f"    const size_t field_offset = {point.field_offset}ull;",
                f"    const size_t field_size = {point.field_size}ull;",
                (
                    "    size_t access_size = boasan_e9_strlen((const char *)size_or_src) + 1;"
                    if point.routine == "strcpy"
                    else "    size_t access_size = size_or_src;"
                ),
                "    uintptr_t access_addr = (uintptr_t)addr;",
                f"    uintptr_t object_base = {state_object};",
                f"    uintptr_t field_base = {state_field};",
                "    if (access_size == object_size && field_offset == 0) return;",
                "    if (field_base == 0 || access_addr < object_base || access_addr >= object_base + object_size)",
                "    {",
                "        object_base = access_addr - field_offset;",
                "        field_base = object_base + field_offset;",
                f"        {state_object} = object_base;",
                f"        {state_field} = field_base;",
                "    }",
                "    if (!boasan_range_inside(access_addr, access_size, object_base, object_size) ||",
                "        !boasan_range_inside(access_addr, access_size, field_base, field_size))",
                "        boasan_e9_report(loc, (const void *)object_base, object_size, field_offset, field_size, addr, access_size, asm_text);",
                "}",
                "",
            ]
        )
    return "\n".join(lines)


def _field_kind_constant(kind: str) -> str:
    return {
        "scalar": "BOASAN_FIELD_SCALAR",
        "pointer": "BOASAN_FIELD_POINTER",
        "array": "BOASAN_FIELD_ARRAY",
        "unknown": "BOASAN_FIELD_UNKNOWN",
    }.get(kind, "BOASAN_FIELD_UNKNOWN")


def _render_field_metadata(plan: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    for block in plan.get("field_metadata", []):
        symbol = str(block.get("symbol", "boasan_fields_unknown"))
        fields = block.get("fields", [])
        if not fields:
            continue
        lines.append(f"static boasan_field_t {symbol}[] = {{")
        for field in fields:
            offset = int(field.get("offset") or 0)
            size = int(field.get("size") or 0)
            kind = _field_kind_constant(str(field.get("kind", "unknown")))
            confidence = int(field.get("confidence") or 0)
            lines.append(f"    {{{offset}u, {size}u, {kind}, {confidence}u}},")
        lines.append("};")
        lines.append("")
    return lines


def render_rules_text(rules: list[E9PatchRule]) -> str:
    lines = ["# BOASan E9Patch rules", ""]
    if not rules:
        lines.append("# No instrumentation points selected.")
        lines.append("")
        return "\n".join(lines)
    for rule in rules:
        lines.extend(
            [
                f"# 0x{rule.instr_addr:x} {rule.kind} {rule.before_or_after}",
                f"# runtime: {rule.runtime_call}({', '.join(rule.args)})",
                f"# reason: {rule.reason}",
                f"-M {shlex.quote(rule.match)} -P {shlex.quote(rule.patch)}",
                "",
            ]
        )
    return "\n".join(lines)


def render_helper_c(plan: dict[str, Any], rules: list[E9PatchRule]) -> str:
    points = plan.get("points", [])
    lines = [
        "/*",
        " * BOASan E9Patch helper scaffold.",
        " *",
        " * TODO: lower each helper to the exact E9Patch helper ABI used by the",
        " * installed e9tool/e9compile version. The instrumentation plan already",
        " * records boasan_check_field / boasan_register_object arguments; this",
        " * scaffold keeps the mapping explicit while avoiding a fake ABI.",
        " */",
        "#include \"boasan_rt.h\"",
        "",
    ]
    lines.extend(_render_field_metadata(plan))
    for rule, point in zip(rules, points):
        if rule.mode == "trap":
            continue
        args = ", ".join(str(arg) for arg in point.get("args", []))
        lines.extend(
            [
                f"void {rule.helper}(void) {{",
                f"    /* {point.get('runtime_call')}({args}); */",
                f"    /* reason: {point.get('reason', '')} */",
                "}",
                "",
            ]
        )
    return "\n".join(lines)


def render_apply_script(
    plan_path: str,
    binary: str,
    output_binary: str,
    rules: list[E9PatchRule],
    *,
    e9tool: str = "e9tool",
    helper_c: str = "out/boasan_e9_helpers.c",
    helper_object: str = "out/boasan_e9_helpers.o",
    mode: str = "helper-call",
) -> str:
    helper_object_arg = None if mode == "trap" else helper_object
    command = render_e9tool_command(
        binary,
        output_binary,
        rules,
        e9tool=e9tool,
        helper_object=helper_object_arg,
    )
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        "",
        f"# Generated from: {plan_path}",
        f"E9TOOL={_shell_quote(e9tool)}",
        "if ! command -v \"$E9TOOL\" >/dev/null 2>&1; then",
        "  echo \"e9tool not found at $E9TOOL; install E9Patch or pass --e9tool when regenerating this script.\" >&2",
        "  exit 127",
        "fi",
        "",
    ]
    if mode == "helper-call":
        lines.extend([
            "# TODO: compile helper C with the e9compile/e9tool flow required by",
            "# your E9Patch checkout. The cc command below is a placeholder object",
            "# build; some E9Patch installs expect e9compile.sh instead.",
            f"cc -O2 -g -fPIC -I runtime -c {_shell_quote(helper_c)} -o {_shell_quote(helper_object)}",
            "",
        ])
    else:
        lines.extend([
            "# Trap mode emits E9Patch `replace trap` rules. Pair the patched binary",
            "# with BOASAN_TRAP_METADATA generated by BOASan's trap-patch analysis.",
            "",
        ])
    lines.extend([command, ""])
    return "\n".join(lines)


def render_e9_trap_apply_script(
    binary: str,
    output_binary: str,
    metadata_path: str,
    rules: list[E9PatchRule],
    *,
    e9tool: str = "e9tool",
    extra_options: list[str] | None = None,
) -> str:
    command = render_e9tool_command(
        binary,
        output_binary,
        rules,
        e9tool=e9tool,
        extra_options=extra_options,
    )
    return "\n".join(
        [
            "#!/usr/bin/env bash",
            "set -euo pipefail",
            "",
            f"E9TOOL={_shell_quote(e9tool)}",
            "if ! command -v \"$E9TOOL\" >/dev/null 2>&1; then",
            "  echo \"e9tool not found at $E9TOOL; install E9Patch first.\" >&2",
            "  exit 127",
            "fi",
            "",
            command,
            f"chmod +x {_shell_quote(output_binary)}",
            "",
            "cat <<'NEXT'",
            "E9Patch trap binary generated.",
            "Run it with:",
            f"  BOASAN_TRAP_METADATA={_shell_quote(metadata_path)} LD_PRELOAD=/path/to/libboasan_rt.so {_shell_quote(output_binary)} [args...]",
            "NEXT",
            "",
        ]
    )


def write_backend_outputs(
    plan_path: str | Path,
    *,
    binary: str,
    output_binary: str,
    rules_out: str | Path,
    helper_out: str | Path,
    script_out: str | Path,
    e9tool: str = "e9tool",
    mode: str = "helper-call",
) -> list[E9PatchRule]:
    plan_file = Path(plan_path)
    plan = json.loads(plan_file.read_text(encoding="utf-8"))
    rules = build_e9patch_rules(plan, mode=mode)

    rules_path = Path(rules_out)
    helper_path = Path(helper_out)
    script_path = Path(script_out)
    for path in (rules_path, helper_path, script_path):
        path.parent.mkdir(parents=True, exist_ok=True)

    rules_path.write_text(
        json.dumps([rule.__dict__ for rule in rules], indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    rules_path.with_suffix(".e9").write_text(render_rules_text(rules), encoding="utf-8")
    helper_path.write_text(render_helper_c(plan, rules), encoding="utf-8")
    script_path.write_text(
        render_apply_script(
            str(plan_file),
            binary,
            output_binary,
            rules,
            e9tool=e9tool,
            helper_c=str(helper_path),
            helper_object=str(helper_path.with_suffix(".o")),
            mode=mode,
        ),
        encoding="utf-8",
    )
    script_path.chmod(0o755)
    write_backend_manifest(
        plan,
        rules,
        plan_path=plan_file,
        binary=binary,
        output_binary=output_binary,
        manifest_path=rules_path.with_name("e9patch_backend_manifest.json"),
        mode=mode,
    )
    return rules


def write_e9_trap_patch_outputs(
    *,
    binary: str | Path,
    analysis_dir: str | Path,
    output_binary: str | Path,
    metadata_path: str | Path,
    rules_out: str | Path,
    script_out: str | Path,
    e9tool: str = "e9tool",
    apply_patch: bool = True,
    extra_options: list[str] | None = None,
) -> dict[str, Any]:
    binary_path = Path(binary)
    output_path = Path(output_binary)
    metadata = Path(metadata_path)
    rules_path = Path(rules_out)
    script_path = Path(script_out)
    for path in (output_path, metadata, rules_path, script_path):
        path.parent.mkdir(parents=True, exist_ok=True)

    points, skipped = collect_trap_patch_points(binary_path, analysis_dir)
    write_trap_metadata(metadata, points)
    write_json(
        metadata.with_suffix(".json"),
        {
            "input_binary": str(binary_path),
            "output_binary": str(output_path),
            "metadata_path": str(metadata),
            "patch_count": len(points),
            "patched_points": [point.__dict__.copy() for point in points],
            "skipped": skipped,
            "patcher": "e9patch",
        },
    )

    rules = build_e9_trap_rules(points)
    rules_path.write_text(
        json.dumps([rule.__dict__ for rule in rules], indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    rules_path.with_suffix(".e9").write_text(render_rules_text(rules), encoding="utf-8")
    script_path.write_text(
        render_e9_trap_apply_script(
            str(binary_path),
            str(output_path),
            str(metadata),
            rules,
            e9tool=e9tool,
            extra_options=extra_options,
        ),
        encoding="utf-8",
    )
    script_path.chmod(0o755)

    command = build_e9tool_argv(
        str(binary_path),
        str(output_path),
        rules,
        e9tool=e9tool,
        extra_options=extra_options,
    )
    apply_result: dict[str, Any] = {
        "applied": False,
        "returncode": None,
        "stdout": "",
        "stderr": "",
    }
    if apply_patch and rules:
        completed = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        apply_result = {
            "applied": completed.returncode == 0,
            "returncode": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }
        if completed.returncode == 0:
            output_path.chmod(output_path.stat().st_mode | 0o111)

    manifest = {
        "backend": "e9patch",
        "mode": "replace-trap",
        "support_level": "e9tool_replace_trap" if apply_result["applied"] else "e9tool_rule_generation",
        "binary": str(binary_path),
        "analysis_dir": str(analysis_dir),
        "output_binary": str(output_path),
        "metadata_path": str(metadata),
        "rules_out": str(rules_path),
        "script_out": str(script_path),
        "patch_count": len(points),
        "skipped_count": len(skipped),
        "e9tool": e9tool,
        "e9tool_options": extra_options or [],
        "e9tool_command": command,
        "apply_result": apply_result,
        "runtime_requirement": "run with BOASAN_TRAP_METADATA and libboasan_rt.so",
        "caveat": "E9Patch trap trampolines must deliver SIGTRAP at a site address accepted by the BOASan runtime; validate with an execution replay before using this as a detection result.",
    }
    write_json(rules_path.with_name("e9patch_trap_manifest.json"), manifest)
    return manifest


def _default_e9compile(e9tool: str) -> str:
    resolved = Path(e9tool).resolve()
    candidate = resolved.parent / "e9compile.sh"
    if candidate.exists():
        return str(candidate)
    sibling = resolved.parent / "e9compile"
    if sibling.exists():
        return str(sibling)
    return "e9compile.sh"


def _default_e9_stdlib(e9tool: str) -> str:
    resolved = Path(e9tool).resolve()
    candidate = resolved.parent / "examples" / "stdlib.c"
    if candidate.exists():
        return str(candidate)
    return "stdlib.c"


def write_e9_call_patch_outputs(
    *,
    binary: str | Path,
    analysis_dir: str | Path,
    output_binary: str | Path,
    rules_out: str | Path,
    helper_out: str | Path,
    e9tool: str = "e9tool",
    e9compile: str | None = None,
    e9_stdlib: str | None = None,
    apply_patch: bool = True,
    extra_options: list[str] | None = None,
    include_bulk: bool = False,
) -> dict[str, Any]:
    binary_path = Path(binary)
    output_path = Path(output_binary)
    rules_path = Path(rules_out)
    helper_path = Path(helper_out)
    out_dir = helper_path.parent
    module_name = helper_path.stem
    for path in (output_path, rules_path, helper_path):
        path.parent.mkdir(parents=True, exist_ok=True)

    check_points, skipped = collect_e9_call_check_points(binary_path, analysis_dir)
    bulk_points: list[E9BulkCheckPoint] = []
    bulk_skipped: list[dict[str, Any]] = []
    if include_bulk:
        bulk_points, bulk_skipped = collect_e9_bulk_check_points(analysis_dir)
    rules = build_e9_call_check_rules(check_points, module_name=module_name)
    rules.extend(build_e9_bulk_check_rules(bulk_points, module_name=module_name))
    stdlib_path = e9_stdlib or _default_e9_stdlib(e9tool)
    helper_path.write_text(
        render_e9_call_helper_c(check_points, e9_stdlib=stdlib_path, bulk_points=bulk_points),
        encoding="utf-8",
    )
    rules_path.write_text(
        json.dumps([rule.__dict__ for rule in rules], indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    rules_path.with_suffix(".e9").write_text(render_rules_text(rules), encoding="utf-8")

    compile_tool = e9compile or _default_e9compile(e9tool)
    compile_result: dict[str, Any] = {
        "compiled": False,
        "returncode": None,
        "stdout": "",
        "stderr": "",
        "command": [compile_tool, helper_path.name],
    }
    apply_result: dict[str, Any] = {
        "applied": False,
        "returncode": None,
        "stdout": "",
        "stderr": "",
    }
    command = build_e9tool_argv(
        str(binary_path),
        str(output_path),
        rules,
        e9tool=e9tool,
        extra_options=extra_options,
    )
    if apply_patch and rules:
        compiled = subprocess.run(
            [compile_tool, helper_path.name],
            cwd=out_dir,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        compile_result = {
            "compiled": compiled.returncode == 0,
            "returncode": compiled.returncode,
            "stdout": compiled.stdout,
            "stderr": compiled.stderr,
            "command": [compile_tool, helper_path.name],
        }
        if compiled.returncode == 0:
            completed = subprocess.run(command, cwd=out_dir, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            apply_result = {
                "applied": completed.returncode == 0,
                "returncode": completed.returncode,
                "stdout": completed.stdout,
                "stderr": completed.stderr,
            }
            if completed.returncode == 0:
                output_path.chmod(output_path.stat().st_mode | 0o111)

    manifest = {
        "backend": "e9patch",
        "mode": "call-helper",
        "support_level": "e9_call_helper" if apply_result["applied"] else "e9_call_rule_generation",
        "binary": str(binary_path),
        "analysis_dir": str(analysis_dir),
        "output_binary": str(output_path),
        "rules_out": str(rules_path),
        "helper_out": str(helper_path),
        "helper_module": str(out_dir / module_name),
        "check_count": len(check_points),
        "bulk_check_count": len(bulk_points),
        "total_check_count": len(check_points) + len(bulk_points),
        "include_bulk": include_bulk,
        "skipped_count": len(skipped) + len(bulk_skipped),
        "skipped": skipped + bulk_skipped,
        "e9tool": e9tool,
        "e9compile": compile_tool,
        "e9_stdlib": stdlib_path,
        "e9tool_options": extra_options or [],
        "e9tool_command": command,
        "compile_result": compile_result,
        "apply_result": apply_result,
        "runtime_requirement": "no BOASan LD_PRELOAD required; helper prints BOASan report and aborts on violation",
    }
    write_json(rules_path.with_name("e9patch_call_manifest.json"), manifest)
    return manifest


def write_backend_manifest(
    plan: dict[str, Any],
    rules: list[E9PatchRule],
    *,
    plan_path: str | Path,
    binary: str,
    output_binary: str,
    manifest_path: str | Path,
    mode: str,
) -> None:
    points = list(plan.get("points", []))
    manifest = {
        "backend": "e9patch",
        "mode": mode,
        "support_level": "minimal_rule_generation",
        "claim": "rules are generated from BOASan instrumentation metadata; end-to-end patching must be validated with the local E9Patch helper ABI",
        "plan_path": str(plan_path),
        "binary": binary,
        "output_binary": output_binary,
        "point_count": len(points),
        "rule_count": len(rules),
        "rule_kinds": dict(sorted(_count_by(rule.kind for rule in rules).items())),
        "requires_runtime": "libboasan_rt.so",
        "requires_manual_validation": True,
    }
    Path(manifest_path).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _count_by(values) -> dict[str, int]:
    counts: dict[str, int] = {}
    for value in values:
        key = str(value)
        counts[key] = counts.get(key, 0) + 1
    return counts


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Generate an E9Patch scaffold from a BOASan plan")
    parser.add_argument("plan", help="path to instrumentation_plan.json")
    parser.add_argument("--binary", required=True, help="input binary to patch")
    parser.add_argument("--output-binary", default="out/boasan_patched", help="patched binary path")
    parser.add_argument("--rules-out", default="out/e9patch_rules.json", help="generated E9 rule JSON")
    parser.add_argument("--helper-out", default="out/boasan_e9_helpers.c", help="generated helper C scaffold")
    parser.add_argument("--script-out", default="out/e9patch_apply.sh", help="generated apply script")
    parser.add_argument("--e9tool", default="e9tool", help="e9tool executable")
    parser.add_argument("--mode", choices=["helper-call", "trap"], default="helper-call", help="E9Patch rule generation mode")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    rules = write_backend_outputs(
        args.plan,
        binary=args.binary,
        output_binary=args.output_binary,
        rules_out=args.rules_out,
        helper_out=args.helper_out,
        script_out=args.script_out,
        e9tool=args.e9tool,
        mode=args.mode,
    )
    print(f"generated {len(rules)} E9Patch {args.mode} rules")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
