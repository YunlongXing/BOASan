from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .access_analysis import is_field_sensitive_candidate
from .elf_loader import canonical_import_name
from .ir import (
    BinaryInfo,
    Function,
    IP_BASE_REGS,
    Instruction,
    MemoryAccess,
    ObjectCandidate,
    ObjectLayout,
    Operand,
    STACK_BASE_REGS,
    SectionInfo,
    SymbolInfo,
    dataclass_to_dict,
)
from .metadata import write_json


ALLOCATORS = {"malloc", "calloc", "realloc", "operator new"}
MEMORY_ROUTINES = {"memcpy", "memmove", "memset", "strcpy", "strncpy", "memcpy_chk"}
GLOBAL_SECTIONS = {".data", ".bss", ".rodata"}
SYSV_ARG_REGISTERS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")

REG_ALIASES = {
    "rax": {"rax", "eax", "ax", "al", "ah"},
    "rbx": {"rbx", "ebx", "bx", "bl", "bh"},
    "rcx": {"rcx", "ecx", "cx", "cl", "ch"},
    "rdx": {"rdx", "edx", "dx", "dl", "dh"},
    "rsi": {"rsi", "esi", "si", "sil"},
    "rdi": {"rdi", "edi", "di", "dil"},
    "rbp": {"rbp", "ebp", "bp", "bpl"},
    "rsp": {"rsp", "esp", "sp", "spl"},
    "r8": {"r8", "r8d", "r8w", "r8b"},
    "r9": {"r9", "r9d", "r9w", "r9b"},
    "r10": {"r10", "r10d", "r10w", "r10b"},
    "r11": {"r11", "r11d", "r11w", "r11b"},
    "r12": {"r12", "r12d", "r12w", "r12b"},
    "r13": {"r13", "r13d", "r13w", "r13b"},
    "r14": {"r14", "r14d", "r14w", "r14b"},
    "r15": {"r15", "r15d", "r15w", "r15b"},
}


@dataclass
class _Span:
    access: MemoryAccess
    start: int
    end: int


@dataclass
class _StackSpan:
    function: str | None
    base_register: str
    disp: int
    end: int
    indexed: bool
    address: int
    text: str


def _addr(address: int | None) -> str:
    if address is None:
        return "unknown"
    return f"0x{address:x}"


def _reg_matches(actual: str | None, canonical: str) -> bool:
    return actual in REG_ALIASES.get(canonical, {canonical})


def _canonical_reg(actual: str | None) -> str | None:
    for canonical, aliases in REG_ALIASES.items():
        if actual in aliases:
            return canonical
    return actual


def _memory_expr(base: str | None, index: str | None, scale: int, disp: int) -> str:
    pieces: list[str] = []
    if base:
        pieces.append(base)
    if index:
        pieces.append(index if scale in (0, 1) else f"{index}*{scale}")
    expr = "+".join(pieces)
    if disp:
        sign = "+" if disp > 0 else "-"
        expr = f"{expr}{sign}0x{abs(disp):x}" if expr else f"{sign}0x{abs(disp):x}"
    return f"[{expr or '0'}]"


def _stack_expr(base: str, disp: int) -> str:
    return _memory_expr(base, None, 1, disp)


def _is_reg_operand(operand: Operand | None, canonical: str) -> bool:
    return operand is not None and operand.kind == "reg" and _reg_matches(operand.reg, canonical)


def _dest_register(instruction: Instruction) -> str | None:
    if not instruction.operands:
        return None
    first = instruction.operands[0]
    if first.kind != "reg":
        return None
    return _canonical_reg(first.reg)


def _dest_memory(instruction: Instruction) -> Operand | None:
    if not instruction.operands:
        return None
    first = instruction.operands[0]
    return first if first.kind == "mem" else None


def _instruction_writes_reg(instruction: Instruction, canonical: str) -> bool:
    dest = _dest_register(instruction)
    return dest == canonical


def _const_arg_before(instructions: list[Instruction], call_index: int, register: str, window: int = 24) -> int | None:
    """Conservatively recover a constant SysV argument value before a call."""
    for instruction in reversed(instructions[max(0, call_index - window):call_index]):
        if not _instruction_writes_reg(instruction, register):
            continue
        if instruction.mnemonic == "mov" and len(instruction.operands) >= 2:
            src = instruction.operands[1]
            if src.kind == "imm":
                return src.imm
            return None
        if instruction.mnemonic == "xor" and len(instruction.operands) >= 2:
            if _is_reg_operand(instruction.operands[0], register) and _is_reg_operand(instruction.operands[1], register):
                return 0
            return None
        if instruction.mnemonic == "lea":
            return None
        return None
    return None


def _pointer_arg_before(
    instructions: list[Instruction],
    call_index: int,
    register: str,
    window: int = 24,
) -> tuple[str | None, int | None, str | None]:
    """Recover a pointer expression loaded into an argument register."""
    for instruction in reversed(instructions[max(0, call_index - window):call_index]):
        if not _instruction_writes_reg(instruction, register):
            continue
        if instruction.mnemonic == "lea" and len(instruction.operands) >= 2:
            src = instruction.operands[1]
            if src.kind == "mem":
                expr = _memory_expr(src.mem_base, src.mem_index, src.mem_scale, src.mem_disp)
                return expr, src.mem_disp, src.mem_base
        if instruction.mnemonic == "mov" and len(instruction.operands) >= 2:
            src = instruction.operands[1]
            if src.kind == "reg":
                return _canonical_reg(src.reg), None, None
            if src.kind == "mem":
                expr = _memory_expr(src.mem_base, src.mem_index, src.mem_scale, src.mem_disp)
                return expr, src.mem_disp, src.mem_base
        return None, None, None
    return None, None, None


def _return_holder_after(instructions: list[Instruction], call_index: int, window: int = 12) -> str:
    """Find where RAX is saved after an allocation call."""
    for instruction in instructions[call_index + 1:call_index + 1 + window]:
        if instruction.mnemonic in {"call", "ret"}:
            break
        if instruction.mnemonic == "mov" and len(instruction.operands) >= 2:
            dest, src = instruction.operands[0], instruction.operands[1]
            if src.kind == "reg" and _reg_matches(src.reg, "rax"):
                if dest.kind == "reg":
                    return _canonical_reg(dest.reg) or dest.text
                if dest.kind == "mem":
                    return _memory_expr(dest.mem_base, dest.mem_index, dest.mem_scale, dest.mem_disp)
        if instruction.memory_operands and instruction.mem_base and _reg_matches(instruction.mem_base, "rax"):
            return "rax"
    return "rax"


def _trace_register_expr_before(
    instructions: list[Instruction],
    call_index: int,
    register: str,
    window: int = 32,
    stop_registers: set[str] | None = None,
) -> str | None:
    """Trace a simple register move chain backwards to a stack slot or register."""
    current = _canonical_reg(register)
    if current is None:
        return None
    if stop_registers and current in stop_registers:
        return current
    for instruction in reversed(instructions[max(0, call_index - window):call_index]):
        if not _instruction_writes_reg(instruction, current):
            continue
        if instruction.mnemonic == "mov" and len(instruction.operands) >= 2:
            src = instruction.operands[1]
            if src.kind == "reg":
                current = _canonical_reg(src.reg)
                if current is None:
                    return None
                if stop_registers and current in stop_registers:
                    return current
                continue
            if src.kind == "mem":
                return _memory_expr(src.mem_base, src.mem_index, src.mem_scale, src.mem_disp)
        if instruction.mnemonic == "lea" and len(instruction.operands) >= 2:
            src = instruction.operands[1]
            if src.kind == "mem":
                return _memory_expr(src.mem_base, src.mem_index, src.mem_scale, src.mem_disp)
        return None
    return current


def _section_contains(section: SectionInfo, address: int) -> bool:
    return section.address <= address < section.address + section.size


def _global_sections(image: BinaryInfo) -> list[SectionInfo]:
    return [
        section
        for section in image.sections
        if section.name in GLOBAL_SECTIONS or section.name.startswith(".rodata")
    ]


def _section_for_address(image: BinaryInfo, address: int) -> SectionInfo | None:
    for section in _global_sections(image):
        if _section_contains(section, address):
            return section
    return None


def _symbols_in_section(image: BinaryInfo, section: SectionInfo) -> list[SymbolInfo]:
    return sorted(
        [
            symbol
            for symbol in image.symbols
            if symbol.section == section.name
            and section.address <= symbol.address < section.address + section.size
        ],
        key=lambda symbol: (symbol.address, symbol.name),
    )


def _symbol_for_address(image: BinaryInfo, section: SectionInfo, address: int) -> tuple[SymbolInfo | None, int | None]:
    symbols = _symbols_in_section(image, section)
    for index, symbol in enumerate(symbols):
        if symbol.size and symbol.address <= address < symbol.address + symbol.size:
            return symbol, symbol.size
        if symbol.address == address:
            if symbol.size:
                return symbol, symbol.size
            next_address = symbols[index + 1].address if index + 1 < len(symbols) else section.address + section.size
            return symbol, max(0, next_address - symbol.address)

    preceding = [symbol for symbol in symbols if symbol.address <= address]
    if preceding:
        symbol = preceding[-1]
        index = symbols.index(symbol)
        next_address = symbols[index + 1].address if index + 1 < len(symbols) else section.address + section.size
        if address < next_address:
            size = symbol.size or max(0, next_address - symbol.address)
            return symbol, size
    return None, None


def _rip_target(instruction: Instruction, operand: Operand) -> int | None:
    if operand.mem_base not in IP_BASE_REGS:
        return None
    return instruction.address + instruction.size + operand.mem_disp


def _plt_stub_map(image: BinaryInfo) -> dict[int, str]:
    """Infer common x86-64 PLT stub addresses from `.rela.plt` ordering."""
    reloc_symbols = [
        relocation.symbol_name
        for relocation in image.relocations
        if relocation.is_plt and relocation.symbol_name
    ]
    if not reloc_symbols:
        return {}

    mapping: dict[int, str] = {}
    plt = image.section_by_name(".plt")
    if plt is not None:
        for index, symbol_name in enumerate(reloc_symbols):
            mapping[plt.address + 16 + index * 16] = symbol_name

    plt_sec = image.section_by_name(".plt.sec")
    if plt_sec is not None:
        for index, symbol_name in enumerate(reloc_symbols):
            mapping[plt_sec.address + index * 16] = symbol_name
    return mapping


def _call_target_name(image: BinaryInfo, instruction: Instruction, plt_map: dict[int, str]) -> str | None:
    if instruction.mnemonic != "call":
        return None

    for token in [instruction.op_str, instruction.symbol or "", instruction.function or ""]:
        for interesting in ALLOCATORS | MEMORY_ROUTINES | {"free"}:
            if interesting in token:
                return interesting

    if instruction.operands:
        target = instruction.operands[0]
        if target.kind == "imm" and target.imm is not None:
            if target.imm in plt_map:
                return canonical_import_name(plt_map[target.imm]) or plt_map[target.imm]
            symbol = image.nearest_symbol(target.imm)
            if symbol is not None:
                return canonical_import_name(symbol.raw_name or symbol.name) or symbol.name
        if target.kind == "mem":
            effective = _rip_target(instruction, target)
            if effective is not None:
                for relocation in image.relocations:
                    if relocation.offset == effective and relocation.symbol_name:
                        return canonical_import_name(relocation.symbol_name) or relocation.symbol_name
    return None


def _allocator_size(name: str, instructions: list[Instruction], call_index: int) -> int | None:
    if name in {"malloc", "operator new"}:
        return _const_arg_before(instructions, call_index, "rdi")
    if name == "calloc":
        count = _const_arg_before(instructions, call_index, "rdi")
        elem_size = _const_arg_before(instructions, call_index, "rsi")
        if count is None or elem_size is None:
            return None
        return count * elem_size
    if name == "realloc":
        return _const_arg_before(instructions, call_index, "rsi")
    return None


def _function_instruction_groups(
    instructions: list[Instruction],
    functions: list[Function] | None,
) -> list[tuple[str | None, list[Instruction]]]:
    if functions:
        for function in functions:
            function_name = function.name or f"sub_{function.start:x}"
            for instruction in function.instructions:
                if instruction.function is None:
                    instruction.function = function_name
        return [
            (function.name or f"sub_{function.start:x}", function.instructions)
            for function in functions
        ]
    grouped: dict[str | None, list[Instruction]] = defaultdict(list)
    for instruction in instructions:
        grouped[instruction.function].append(instruction)
    return [
        (function_name, sorted(group, key=lambda insn: insn.address))
        for function_name, group in grouped.items()
    ]


def _direct_call_target(instruction: Instruction) -> int | None:
    if instruction.mnemonic != "call" or not instruction.operands:
        return None
    target = instruction.operands[0]
    if target.kind == "imm":
        return target.imm
    return None


def _function_name_for_address(functions: list[Function] | None, address: int | None) -> str | None:
    if functions is None or address is None:
        return None
    for function in functions:
        if function.start == address:
            return function.name or f"sub_{function.start:x}"
    return None


def _argument_storage_expr(group: list[Instruction] | None, register: str, window: int = 16) -> str:
    if group is None:
        return register
    for instruction in group[:window]:
        if instruction.mnemonic == "call":
            break
        if instruction.mnemonic == "mov" and len(instruction.operands) >= 2:
            dest, src = instruction.operands[0], instruction.operands[1]
            if dest.kind == "mem" and src.kind == "reg" and _reg_matches(src.reg, register):
                return _memory_expr(dest.mem_base, dest.mem_index, dest.mem_scale, dest.mem_disp)
    return register


def recover_heap_objects(
    image: BinaryInfo,
    instructions: list[Instruction],
    functions: list[Function] | None = None,
) -> list[ObjectCandidate]:
    plt_map = _plt_stub_map(image)
    objects: list[ObjectCandidate] = []
    for function_name, group in _function_instruction_groups(instructions, functions):
        for index, instruction in enumerate(group):
            target_name = canonical_import_name(_call_target_name(image, instruction, plt_map))
            if target_name not in ALLOCATORS:
                continue
            size = _allocator_size(target_name, group, index)
            base_expr = _return_holder_after(group, index)
            evidence = [
                f"{_addr(instruction.address)} calls {target_name}",
                f"return value tracked to {base_expr}",
            ]
            if size is None:
                evidence.append("allocation size is non-constant or not recovered")
            else:
                evidence.append(f"constant allocation size {size}")
            confidence = 0.82 if size is not None else 0.68
            objects.append(
                ObjectCandidate(
                    id=f"heap:{_addr(instruction.address)}",
                    kind="heap",
                    base_expr=base_expr,
                    size=size,
                    function=function_name,
                    allocation_site=instruction.address,
                    confidence=confidence,
                    evidence=evidence,
                )
            )
    return objects


def recover_heap_argument_objects(
    image: BinaryInfo,
    instructions: list[Instruction],
    heap_objects: list[ObjectCandidate],
    functions: list[Function] | None = None,
) -> list[ObjectCandidate]:
    plt_map = _plt_stub_map(image)
    heap_by_expr = {obj.base_expr: obj for obj in heap_objects if obj.kind == "heap"}
    heap_base_registers = {
        _canonical_reg(expr)
        for expr in heap_by_expr
        if _canonical_reg(expr) is not None
    }
    groups_by_name = {
        name: group
        for name, group in _function_instruction_groups(instructions, functions)
        if name is not None
    }
    objects: list[ObjectCandidate] = []
    for function_name, group in _function_instruction_groups(instructions, functions):
        for index, instruction in enumerate(group):
            target_name = _function_name_for_address(functions, _direct_call_target(instruction))
            if target_name is None:
                target_name = canonical_import_name(_call_target_name(image, instruction, plt_map))
            if not target_name or target_name in ALLOCATORS or target_name in MEMORY_ROUTINES or target_name == "free":
                continue
            for arg_reg in SYSV_ARG_REGISTERS:
                expr = _trace_register_expr_before(
                    group,
                    index,
                    arg_reg,
                    stop_registers=heap_base_registers,
                )
                if expr is None:
                    continue
                source = heap_by_expr.get(expr)
                if source is None:
                    continue
                target_base_expr = _argument_storage_expr(groups_by_name.get(target_name), arg_reg)
                evidence = [
                    f"{_addr(instruction.address)} passes {source.id} to {target_name} in {arg_reg}",
                    f"{target_name} tracks {arg_reg} as {target_base_expr}",
                    f"argument object derived from allocation at {_addr(source.allocation_site)}",
                ]
                objects.append(
                    ObjectCandidate(
                        id=f"heaparg:{target_name}:{arg_reg}:{_addr(source.allocation_site)}",
                        kind="heap",
                        base_expr=target_base_expr,
                        size=source.size,
                        function=target_name,
                        allocation_site=source.allocation_site,
                        confidence=round(max(0.0, min(0.88, source.confidence - 0.01)), 2),
                        evidence=evidence,
                    )
                )
    return objects


def _stack_spans(instructions: Iterable[Instruction]) -> list[_StackSpan]:
    spans: list[_StackSpan] = []
    for instruction in instructions:
        if instruction.mnemonic == "nop":
            continue
        for operand in instruction.operands:
            if not operand.is_memory or operand.mem_base not in STACK_BASE_REGS:
                continue
            base = _canonical_reg(operand.mem_base) or operand.mem_base
            disp = operand.mem_disp
            if base == "rbp" and disp >= 0:
                continue
            span_end = disp + max(operand.size, 1)
            spans.append(
                _StackSpan(
                    function=instruction.function,
                    base_register=base,
                    disp=disp,
                    end=span_end,
                    indexed=operand.mem_index is not None,
                    address=instruction.address,
                    text=instruction.text,
                )
            )
    return spans


def _cluster_stack_spans(spans: list[_StackSpan], gap_threshold: int = 32) -> list[list[_StackSpan]]:
    if not spans:
        return []
    ordered = sorted(spans, key=lambda span: (span.function or "", span.base_register, span.disp, span.address))
    clusters: list[list[_StackSpan]] = [[ordered[0]]]
    cluster_end = ordered[0].end
    last_key = (ordered[0].function, ordered[0].base_register)
    for span in ordered[1:]:
        key = (span.function, span.base_register)
        if key != last_key or span.disp - cluster_end > gap_threshold:
            clusters.append([span])
            cluster_end = span.end
            last_key = key
            continue
        clusters[-1].append(span)
        cluster_end = max(cluster_end, span.end)
    return clusters


def _routine_size_arg(name: str, instructions: list[Instruction], call_index: int) -> int | None:
    if name in {"memcpy", "memmove", "memset", "strncpy", "memcpy_chk"}:
        return _const_arg_before(instructions, call_index, "rdx")
    return None


def _stack_objects_from_memory_routines(
    image: BinaryInfo,
    instructions: list[Instruction],
    functions: list[Function] | None,
) -> dict[tuple[str | None, str], ObjectCandidate]:
    plt_map = _plt_stub_map(image)
    candidates: dict[tuple[str | None, str], ObjectCandidate] = {}
    for function_name, group in _function_instruction_groups(instructions, functions):
        for index, instruction in enumerate(group):
            routine = canonical_import_name(_call_target_name(image, instruction, plt_map))
            if routine not in MEMORY_ROUTINES:
                continue
            ptr_expr, disp, base = _pointer_arg_before(group, index, "rdi")
            if ptr_expr is None or base not in STACK_BASE_REGS:
                continue
            size = _routine_size_arg(routine, group, index)
            key = (function_name, ptr_expr)
            evidence = [
                f"{_addr(instruction.address)} calls {routine} with destination {ptr_expr}",
            ]
            if size is not None:
                evidence.append(f"routine byte count {size}")
            candidates[key] = ObjectCandidate(
                id=f"stack:{function_name or 'unknown'}:{ptr_expr}",
                kind="stack",
                base_expr=ptr_expr,
                size=size,
                function=function_name,
                allocation_site=None,
                confidence=0.84 if size is not None else 0.72,
                evidence=evidence,
            )
    return candidates


def recover_stack_objects(
    image: BinaryInfo,
    instructions: list[Instruction],
    functions: list[Function] | None = None,
) -> list[ObjectCandidate]:
    candidates = _stack_objects_from_memory_routines(image, instructions, functions)

    for cluster in _cluster_stack_spans(_stack_spans(instructions)):
        min_disp = min(span.disp for span in cluster)
        max_end = max(span.end for span in cluster)
        function_name = cluster[0].function
        base_register = cluster[0].base_register
        base_expr = _stack_expr(base_register, min_disp)
        key = (function_name, base_expr)
        size = max_end - min_disp if max_end > min_disp else None
        evidence = [
            f"{_addr(span.address)} {span.text}"
            for span in sorted(cluster, key=lambda item: item.address)[:8]
        ]
        if any(span.indexed for span in cluster):
            evidence.append("indexed stack access observed")

        existing = candidates.get(key)
        if existing is not None:
            if existing.size is None:
                existing.size = size
            elif size is not None:
                existing.size = max(existing.size, size)
            existing.confidence = max(existing.confidence, 0.78)
            existing.evidence.extend(evidence)
            continue

        candidates[key] = ObjectCandidate(
            id=f"stack:{function_name or 'unknown'}:{base_expr}",
            kind="stack",
            base_expr=base_expr,
            size=size,
            function=function_name,
            allocation_site=None,
            confidence=0.70 if any(span.indexed for span in cluster) else 0.58,
            evidence=evidence,
        )

    return sorted(candidates.values(), key=lambda obj: (obj.function or "", obj.base_expr))


def recover_global_objects(image: BinaryInfo, instructions: list[Instruction]) -> list[ObjectCandidate]:
    candidates: dict[str, ObjectCandidate] = {}
    for instruction in instructions:
        for operand in instruction.operands:
            target = _rip_target(instruction, operand) if operand.is_memory else None
            if target is None:
                continue
            section = _section_for_address(image, target)
            if section is None:
                continue
            symbol, symbol_size = _symbol_for_address(image, section, target)
            if symbol is not None:
                base_expr = symbol.name
                base_address = symbol.address
                size = symbol_size
                confidence = 0.88 if symbol.size else 0.76
            else:
                base_expr = f"0x{target:x}"
                base_address = target
                size = section.address + section.size - target
                confidence = 0.58

            object_id = f"global:{section.name}:{base_expr}"
            evidence = f"{_addr(instruction.address)} RIP-relative access to {_addr(target)} in {section.name}"
            existing = candidates.get(object_id)
            if existing is not None:
                existing.evidence.append(evidence)
                continue
            candidates[object_id] = ObjectCandidate(
                id=object_id,
                kind="global",
                base_expr=base_expr if symbol is not None else f"{base_expr}@{section.name}",
                size=size,
                function=instruction.function,
                allocation_site=base_address,
                confidence=confidence,
                evidence=[evidence],
            )
    return sorted(candidates.values(), key=lambda obj: obj.id)


def _dedupe_candidates(candidates: Iterable[ObjectCandidate]) -> list[ObjectCandidate]:
    deduped: dict[tuple[str, str, str | None, int | None], ObjectCandidate] = {}
    for candidate in candidates:
        key = (candidate.kind, candidate.base_expr, candidate.function, candidate.allocation_site)
        existing = deduped.get(key)
        if existing is None:
            deduped[key] = candidate
            continue
        if existing.size is None:
            existing.size = candidate.size
        elif candidate.size is not None:
            existing.size = max(existing.size, candidate.size)
        existing.confidence = max(existing.confidence, candidate.confidence)
        existing.evidence.extend(candidate.evidence)
    for index, candidate in enumerate(deduped.values()):
        candidate.id = candidate.id or f"{candidate.kind}:{index}"
        candidate.evidence = list(dict.fromkeys(candidate.evidence))
    return sorted(deduped.values(), key=lambda obj: (obj.kind, obj.function or "", obj.base_expr))


def recover_object_candidates(
    image: BinaryInfo,
    instructions: list[Instruction],
    functions: list[Function] | None = None,
) -> list[ObjectCandidate]:
    """Recover heap, stack, and global object candidates for Phase 3."""
    candidates: list[ObjectCandidate] = []
    heap_objects = recover_heap_objects(image, instructions, functions)
    candidates.extend(heap_objects)
    candidates.extend(recover_heap_argument_objects(image, instructions, heap_objects, functions))
    candidates.extend(recover_stack_objects(image, instructions, functions))
    candidates.extend(recover_global_objects(image, instructions))
    return _dedupe_candidates(candidates)


def objects_to_dict(image: BinaryInfo, objects: list[ObjectCandidate]) -> dict[str, object]:
    return {
        "binary": {
            "path": image.path,
            "arch": image.arch,
            "entry": image.entry,
            "text_base": image.text_base,
            "is_pie": image.is_pie,
        },
        "object_count": len(objects),
        "objects": dataclass_to_dict(objects),
    }


def write_objects_json(
    image: BinaryInfo,
    objects: list[ObjectCandidate],
    output_path: str | Path = "out/objects.json",
) -> None:
    write_json(output_path, objects_to_dict(image, objects))


# ---------------------------------------------------------------------------
# Legacy field-analysis object layout recovery.
# ---------------------------------------------------------------------------


def _object_kind(access: MemoryAccess) -> str | None:
    if access.base is None:
        return None
    if access.base in STACK_BASE_REGS and access.disp < 0:
        return "stack"
    if access.base not in STACK_BASE_REGS and access.disp >= 0:
        return "register"
    return None


def _span_for_access(access: MemoryAccess) -> _Span:
    return _Span(
        access=access,
        start=access.disp,
        end=access.disp + max(access.access_size, 1),
    )


def _clusters(spans: list[_Span], gap_threshold: int) -> list[list[_Span]]:
    if not spans:
        return []
    ordered = sorted(spans, key=lambda span: (span.start, span.end, span.access.address))
    clusters: list[list[_Span]] = [[ordered[0]]]
    cluster_end = ordered[0].end
    for span in ordered[1:]:
        if span.start - cluster_end > gap_threshold:
            clusters.append([span])
            cluster_end = span.end
            continue
        clusters[-1].append(span)
        cluster_end = max(cluster_end, span.end)
    return clusters


def _confidence(kind: str, access_count: int, distinct_offsets: int) -> float:
    base = 0.48
    if kind == "stack":
        base += 0.08
    if distinct_offsets >= 2:
        base += 0.14
    base += min(0.18, access_count * 0.025)
    return min(0.95, base)


def recover_objects(
    accesses: Iterable[MemoryAccess],
    *,
    gap_threshold: int = 64,
) -> list[ObjectLayout]:
    """Recover object layouts for the earlier field-boundary MVP path."""
    grouped: dict[tuple[str, str], list[_Span]] = defaultdict(list)
    for access in accesses:
        if not is_field_sensitive_candidate(access):
            continue
        kind = _object_kind(access)
        if kind is None or access.base is None:
            continue
        grouped[(kind, access.base)].append(_span_for_access(access))

    objects: list[ObjectLayout] = []
    for (kind, base_register), spans in sorted(grouped.items()):
        for cluster_index, cluster in enumerate(_clusters(spans, gap_threshold)):
            min_disp = min(span.start for span in cluster)
            max_disp = max(span.end for span in cluster)
            base_disp_bias = min_disp if kind == "stack" else 0
            object_size = max_disp - base_disp_bias
            object_id = f"{kind}:{base_register}:{cluster_index}"
            offsets = {
                span.access.disp - base_disp_bias
                for span in cluster
            }
            confidence = _confidence(kind, len(cluster), len(offsets))
            evidence = sorted({span.access.address for span in cluster})

            layout = ObjectLayout(
                object_id=object_id,
                kind=kind,
                base_register=base_register,
                size=object_size,
                min_disp=min_disp,
                max_disp=max_disp,
                base_disp_bias=base_disp_bias,
                confidence=confidence,
                access_count=len(cluster),
                evidence_addresses=evidence,
            )
            for span in cluster:
                span.access.object_id = object_id
                span.access.normalized_offset = span.access.disp - base_disp_bias
                span.access.confidence = max(span.access.confidence, confidence)
                span.access.reason = "fixed-offset object cluster"
            objects.append(layout)

    return objects
