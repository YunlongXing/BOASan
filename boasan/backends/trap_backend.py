from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..metadata import read_json, write_json


@dataclass
class TrapPatchPoint:
    address: int
    file_offset: int
    instruction_size: int
    access_size: int
    operation: str
    base_reg: str
    index_reg: str
    scale: int
    disp: int
    imm: int
    value_reg: str
    target_reg: str
    site: str
    instruction: str
    reason: str
    field_offset: int = 0
    field_size: int = 0


@dataclass
class TrapPatchResult:
    input_binary: str
    output_binary: str
    metadata_path: str
    patch_count: int
    patched_points: list[TrapPatchPoint] = field(default_factory=list)
    skipped: list[dict[str, Any]] = field(default_factory=list)


REG_PATTERN = (
    r"(?:r(?:1[0-5]|[8-9])(?:[bwd])?|r(?:ax|bx|cx|dx|si|di|bp|sp)|"
    r"e(?:ax|bx|cx|dx|si|di|bp|sp)|[abcd][lh]|[abcd]x|[sd]i|[bs]p)"
)
STORE_MOV_RE = re.compile(r"\bmov\s+(?P<size>byte|word|dword|qword)\s+ptr\s+\[[^\]]+\]\s*,\s*(?P<value>[^,]+)$")
LOAD_MOV_RE = re.compile(rf"\bmov\s+(?P<target>{REG_PATTERN})\s*,\s*(?P<size>byte|word|dword|qword)\s+ptr\s+\[[^\]]+\]$")
INT_RE = re.compile(r"[-+]?(?:0x[0-9a-fA-F]+|\d+)$")
REG_RE = re.compile(rf"{REG_PATTERN}$")


def _section_offset_for_va(binary: Path, address: int) -> int:
    from elftools.elf.elffile import ELFFile

    with binary.open("rb") as handle:
        elf = ELFFile(handle)
        for section in elf.iter_sections():
            header = section.header
            start = int(header["sh_addr"])
            size = int(header["sh_size"])
            if start <= address < start + size:
                return int(header["sh_offset"]) + (address - start)
    raise ValueError(f"could not map virtual address 0x{address:x} to file offset")


def _instruction_sizes(disasm: dict[str, Any]) -> dict[int, int]:
    sizes: dict[int, int] = {}
    for insn in disasm.get("instructions", []):
        sizes[int(insn["address"])] = int(insn["size"])
    return sizes


def _parse_store_value(instruction: str) -> tuple[int, str] | None:
    match = STORE_MOV_RE.search(instruction)
    if not match:
        return None
    value = match.group("value").strip().lower()
    if INT_RE.fullmatch(value):
        return int(value, 0), "none"
    if REG_RE.fullmatch(value):
        return 0, value
    return None


def _parse_load_target(instruction: str) -> str | None:
    match = LOAD_MOV_RE.search(instruction)
    if not match:
        return None
    return match.group("target").strip().lower()


def _safe_site(address: int) -> str:
    return f"trap_0x{address:x}"


def _candidate_from_access(binary: Path, access: dict[str, Any], sizes: dict[int, int]) -> tuple[TrapPatchPoint | None, dict[str, Any] | None]:
    if not access.get("fatal_check"):
        return None, None
    if not access.get("needs_check"):
        return None, None
    operand = dict(access.get("operand") or {})
    if not operand.get("index"):
        reason = str(access.get("reason") or "").lower()
        if "indexed access" not in reason:
            return None, None
        if not operand.get("base"):
            return None, {
                "address": access.get("address"),
                "instruction": str(access.get("instruction", "")),
                "reason": "computed-address trap candidate has no base register",
            }
    instruction = str(access.get("instruction", ""))
    operation = "store" if access.get("is_write") else "load"
    imm = 0
    value_reg = "none"
    target_reg = "none"
    if operation == "store":
        store_value = _parse_store_value(instruction)
        if store_value is None:
            return None, {
                "address": access.get("address"),
                "instruction": instruction,
                "reason": "only indexed mov stores with immediate or register values are supported by the trap backend MVP",
            }
        imm, value_reg = store_value
    else:
        load_target = _parse_load_target(instruction)
        if load_target is None:
            return None, {
                "address": access.get("address"),
                "instruction": instruction,
                "reason": "only indexed mov loads into a register are supported by the trap backend MVP",
            }
        target_reg = load_target

    address = int(access.get("instr_addr") or access.get("address"))
    instruction_size = sizes.get(address)
    if instruction_size is None:
        return None, {"address": address, "instruction": instruction, "reason": "missing instruction size"}
    if instruction_size < 2:
        return None, {"address": address, "instruction": instruction, "reason": "instruction too small to patch"}

    access_size = int(access.get("access_size") or operand.get("size") or 0)
    if access_size not in {1, 2, 4, 8}:
        return None, {"address": address, "instruction": instruction, "reason": f"unsupported access size {access_size}"}

    return (
        TrapPatchPoint(
            address=address,
            file_offset=_section_offset_for_va(binary, address),
            instruction_size=instruction_size,
            access_size=access_size,
            operation=operation,
            base_reg=str(operand.get("base") or "none"),
            index_reg=str(operand.get("index") or "none"),
            scale=int(operand.get("scale") or 1),
            disp=int(operand.get("disp") or 0),
            imm=imm,
            value_reg=value_reg,
            target_reg=target_reg,
            site=_safe_site(address),
            instruction=instruction,
            reason=str(access.get("reason") or f"indexed field-sensitive {operation}"),
        ),
        None,
    )


def _point_to_dict(point: TrapPatchPoint) -> dict[str, Any]:
    return point.__dict__.copy()


def _metadata_line(point: TrapPatchPoint) -> str:
    return (
        f"{point.address:x} {point.instruction_size} {point.access_size} "
        f"{point.operation} {point.base_reg} {point.index_reg} {point.scale} {point.disp} "
        f"{point.imm:x} {point.value_reg} {point.target_reg} {point.site} "
        f"{point.field_offset} {point.field_size}\n"
    )


def collect_trap_patch_points(
    binary: str | Path,
    analysis_dir: str | Path,
) -> tuple[list[TrapPatchPoint], list[dict[str, Any]]]:
    binary_path = Path(binary)
    analysis = Path(analysis_dir)
    disasm = read_json(analysis / "disasm.json")
    accesses = read_json(analysis / "accesses.json").get("accesses", [])
    sizes = _instruction_sizes(disasm)
    fields_path = analysis / "fields.json"
    fields = read_json(fields_path).get("fields", []) if fields_path.exists() else []
    fields_by_id = {
        f"{item.get('object_id')}:field_{int(item.get('offset', 0)):x}": item
        for item in fields
    }

    points: list[TrapPatchPoint] = []
    skipped: list[dict[str, Any]] = []
    for access in accesses:
        point, skip = _candidate_from_access(binary_path, access, sizes)
        if point is not None:
            candidate = fields_by_id.get(access.get("field_id"), {})
            point.field_offset = int(candidate.get("offset") or 0)
            point.field_size = int(candidate.get("size") or 0)
            points.append(point)
        if skip is not None:
            skipped.append(skip)
    return points, skipped


def write_trap_metadata(metadata_path: str | Path, points: list[TrapPatchPoint]) -> None:
    metadata = Path(metadata_path)
    metadata.parent.mkdir(parents=True, exist_ok=True)
    with metadata.open("w", encoding="utf-8") as handle:
        handle.write("# addr instr_size access_size op base_reg index_reg scale disp imm value_reg target_reg site field_offset field_size\n")
        for point in points:
            handle.write(_metadata_line(point))


def apply_trap_patch(
    binary: str | Path,
    analysis_dir: str | Path,
    output_binary: str | Path,
    metadata_path: str | Path,
) -> TrapPatchResult:
    binary_path = Path(binary)
    output = Path(output_binary)
    metadata = Path(metadata_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    metadata.parent.mkdir(parents=True, exist_ok=True)

    points, skipped = collect_trap_patch_points(binary_path, analysis_dir)
    shutil.copy2(binary_path, output)
    if points:
        with output.open("r+b") as handle:
            for point in points:
                handle.seek(point.file_offset)
                handle.write(bytes([0xCC]) + bytes([0x90] * (point.instruction_size - 1)))
        mode = output.stat().st_mode
        output.chmod(mode | 0o111)

    write_trap_metadata(metadata, points)

    result = TrapPatchResult(
        input_binary=str(binary_path),
        output_binary=str(output),
        metadata_path=str(metadata),
        patch_count=len(points),
        patched_points=points,
        skipped=skipped,
    )
    write_json(metadata.with_suffix(".json"), {
        "input_binary": result.input_binary,
        "output_binary": result.output_binary,
        "metadata_path": result.metadata_path,
        "patch_count": result.patch_count,
        "patched_points": [_point_to_dict(point) for point in points],
        "skipped": skipped,
    })
    return result
