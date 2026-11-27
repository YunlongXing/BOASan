from __future__ import annotations
from .pointer_state import PointerRef, clear_heap_members, derived, entry_aliases, field_anchor, heap_member_key, instruction_states, known_heap_pointer, ref_matches, stack_key

from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path

from .elf_loader import canonical_import_name
from .ir import (
    BinaryInfo,
    FieldCandidate,
    Function,
    IP_BASE_REGS,
    Instruction,
    MemoryAccess,
    MemoryOperand,
    ObjectCandidate,
    Operand,
    STACK_BASE_REGS,
    dataclass_to_dict,
)
from .metadata import write_json


WRITE_MNEMONIC_PREFIXES = (
    "mov",
    "stos",
    "xchg",
    "cmpxchg",
    "xadd",
    "inc",
    "dec",
    "add",
    "sub",
    "and",
    "or",
    "xor",
)

BULK_ROUTINES = {"memcpy", "memmove", "memset", "strcpy", "strncpy", "memcpy_chk"}
CONST_OBJECT_ID = "$const"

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


def _addr(address: int) -> str:
    return f"0x{address:x}"


def _reg_matches(actual: str | None, canonical: str | None) -> bool:
    if actual is None or canonical is None:
        return False
    return actual in REG_ALIASES.get(canonical, {canonical})


def _canonical_reg(actual: str | None) -> str | None:
    for canonical, aliases in REG_ALIASES.items():
        if actual in aliases:
            return canonical
    return actual


def _infer_kind(instruction: Instruction, operand: MemoryOperand) -> str:
    if operand.access != "unknown":
        return operand.access
    mnemonic = instruction.mnemonic.lower()
    if mnemonic.startswith(WRITE_MNEMONIC_PREFIXES):
        return "readwrite" if mnemonic not in ("mov", "movabs") else "unknown"
    return "unknown"


def is_field_sensitive_candidate(access: MemoryAccess) -> bool:
    if access.base is None or access.base in IP_BASE_REGS:
        return False
    if access.access_size <= 0:
        return False
    if access.index is not None:
        return False
    if access.base in STACK_BASE_REGS:
        return access.disp != 0
    return access.disp >= 0


def analyze_accesses(instructions: Iterable[Instruction]) -> list[MemoryAccess]:
    """Legacy access extraction used by the earlier field-layout MVP."""
    accesses: list[MemoryAccess] = []
    for instruction in instructions:
        for operand in instruction.memory_operands:
            access = MemoryAccess(
                address=instruction.address,
                instruction=instruction.text,
                operand=operand,
                access_size=operand.size,
                access_kind=_infer_kind(instruction, operand),
                section=instruction.section,
                symbol=instruction.symbol,
            )
            if is_field_sensitive_candidate(access):
                access.confidence = 0.45
                access.reason = "fixed-offset memory operand"
            else:
                access.confidence = 0.1
                access.reason = "not a field-sensitive fixed-offset candidate"
            accesses.append(access)
    return accesses


def _parse_stack_expr(expr: str) -> tuple[str | None, int | None]:
    if not expr.startswith("[") or not expr.endswith("]"):
        return None, None
    inner = expr[1:-1].replace(" ", "")
    for base in ("rbp", "rsp"):
        if not inner.startswith(base):
            continue
        rest = inner[len(base):]
        if not rest:
            return base, 0
        sign = 1
        if rest[0] == "+":
            raw = rest[1:]
        elif rest[0] == "-":
            sign = -1
            raw = rest[1:]
        else:
            return None, None
        try:
            return base, sign * int(raw, 0)
        except ValueError:
            return None, None
    return None, None


def _rip_target(instruction: Instruction, operand: Operand) -> int | None:
    if operand.mem_base not in IP_BASE_REGS:
        return None
    return instruction.address + instruction.size + operand.mem_disp


def _relative_offset(obj: ObjectCandidate, instruction: Instruction, operand: Operand) -> int | None:
    if not operand.is_memory:
        return None
    if obj.kind == "global" and obj.allocation_site is not None:
        target = _rip_target(instruction, operand)
        if target is None:
            return None
        offset = target - obj.allocation_site
    else:
        stack_base, stack_disp = _parse_stack_expr(obj.base_expr)
        if stack_base is not None and stack_disp is not None:
            if obj.kind == "heap":
                return None
            if operand.mem_base not in STACK_BASE_REGS or not _reg_matches(operand.mem_base, stack_base):
                return None
            offset = operand.mem_disp - stack_disp
        else:
            base_reg = _canonical_reg(obj.base_expr)
            if operand.mem_base in IP_BASE_REGS or not _reg_matches(operand.mem_base, base_reg):
                return None
            offset = operand.mem_disp
    if offset < 0:
        return None
    if obj.size is not None and offset > obj.size:
        return None
    return offset


def _matches_heap_slot(obj: ObjectCandidate, operand: Operand) -> bool:
    stack_base, stack_disp = _parse_stack_expr(obj.base_expr)
    return (
        obj.kind == "heap"
        and stack_base is not None
        and stack_disp is not None
        and operand.is_memory
        and operand.mem_base in STACK_BASE_REGS
        and _reg_matches(operand.mem_base, stack_base)
        and operand.mem_index is None
        and operand.mem_disp == stack_disp
    )


def _alias_relative_offset(
    obj: ObjectCandidate,
    operand: Operand,
    aliases: dict[str, tuple[str, int, bool]],
) -> tuple[int | None, bool]:
    if not operand.is_memory or operand.mem_base is None:
        return None, False
    alias = aliases.get(_canonical_reg(operand.mem_base) or operand.mem_base)
    if not ref_matches(alias, obj.id):
        return None, False
    offset = alias[1] + operand.mem_disp
    dynamic = alias[2] or operand.mem_index is not None
    if offset < 0 and not dynamic:
        return None, dynamic
    if obj.size is not None and offset > obj.size:
        return None, dynamic
    return offset, dynamic


def _relative_offset_with_alias(
    obj: ObjectCandidate,
    instruction: Instruction,
    operand: Operand,
    aliases: dict[str, tuple[str, int, bool]],
) -> tuple[int | None, bool]:
    offset = None if obj.kind == "heap" else _relative_offset(obj, instruction, operand)
    if offset is not None:
        return offset, operand.mem_index is not None
    return _alias_relative_offset(obj, operand, aliases)


def _set_alias(aliases: dict[str, tuple[str, int, bool]], reg: str | None, value: tuple[str, int, bool] | None) -> None:
    canonical = _canonical_reg(reg)
    if canonical is None:
        return
    if value is None:
        aliases.pop(canonical, None)
    else:
        aliases[canonical] = value if isinstance(value, PointerRef) else PointerRef(*value)


def _object_base_alias(objects: list[ObjectCandidate], reg: str | None) -> tuple[str, int, bool] | None:
    for obj in objects:
        if obj.kind == "global" or obj.base_expr.startswith("["):
            continue
        if _reg_matches(reg, _canonical_reg(obj.base_expr)):
            return (obj.id, 0, False)
    return None


def _kill_call_clobbered_aliases(aliases: dict[str, tuple[str, int, bool]]) -> None:
    for register in ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"):
        aliases.pop(register, None)


def _update_aliases(
    aliases: dict[str, tuple[str, int, bool]],
    objects: list[ObjectCandidate],
    instruction: Instruction,
) -> None:
    if instruction.mnemonic == "call":
        clear_heap_members(aliases)
        _kill_call_clobbered_aliases(aliases)
        for obj in objects:
            if obj.kind == "heap" and obj.allocation_site == instruction.address:
                aliases["rax"] = PointerRef(obj.id, 0, False)
        return

    if not instruction.operands:
        return
    dest = instruction.operands[0]
    member = heap_member_key(dest, aliases, objects)
    if member is not None and instruction.mnemonic == "mov" and len(instruction.operands) >= 2:
        src = instruction.operands[1]
        value = aliases.get(_canonical_reg(src.reg) or "") if src.kind == "reg" and src.size == 8 else None
        if known_heap_pointer(value, objects):
            aliases[member] = value
        else:
            aliases.pop(member, None)
        return
    if member is not None and instruction.mnemonic not in {"cmp", "test"}:
        aliases.pop(member, None)
    elif dest.is_memory and stack_key(dest) is None and instruction.mnemonic not in {"cmp", "test"}:
        clear_heap_members(aliases)
    slot = stack_key(dest)
    if slot is not None and instruction.mnemonic == "mov" and len(instruction.operands) >= 2:
        src = instruction.operands[1]
        value = aliases.get(_canonical_reg(src.reg) or "") if src.kind == "reg" and src.size == 8 else None
        if value is None:
            aliases.pop(slot, None)
        else:
            aliases[slot] = value
        return
    if dest.kind != "reg":
        return
    dest_reg = _canonical_reg(dest.reg)
    if dest_reg is None:
        return

    if instruction.mnemonic == "mov" and len(instruction.operands) >= 2:
        src = instruction.operands[1]
        if src.kind == "reg":
            constant = aliases.get(_canonical_reg(src.reg) or "")
            if (constant is not None and constant[0] == CONST_OBJECT_ID
                    and src.size == dest.size and dest.size in {4, 8}):
                _set_alias(aliases, dest_reg, (CONST_OBJECT_ID, constant[1], False))
                return
            src_alias = aliases.get(_canonical_reg(src.reg) or "") if src.size in {0, 8} and dest.size in {0, 8} and src.reg == _canonical_reg(src.reg) and dest.reg == dest_reg else None
            _set_alias(aliases, dest_reg, src_alias)
            return
        if src.kind == "imm" and src.imm is not None and dest.size in {4, 8}:
            mask = (1 << (dest.size * 8)) - 1
            _set_alias(aliases, dest_reg, (CONST_OBJECT_ID, src.imm & mask, False))
            return
        if src.is_memory:
            slot = stack_key(src)
            if slot is not None and src.size == 8 and dest.size == 8:
                _set_alias(aliases, dest_reg, aliases.get(slot))
                return
            member = heap_member_key(src, aliases, objects)
            if member is not None:
                _set_alias(aliases, dest_reg, aliases.get(member))
                return
            for obj in objects:
                if _matches_heap_slot(obj, src):
                    _set_alias(aliases, dest_reg, (obj.id, 0, False))
                    return
        _set_alias(aliases, dest_reg, None)
        return

    if instruction.mnemonic == "lea" and len(instruction.operands) >= 2:
        src = instruction.operands[1]
        if src.is_memory:
            base_alias = aliases.get(_canonical_reg(src.mem_base) or "")
            if base_alias is not None:
                dynamic = base_alias[2] or src.mem_index is not None
                offset = base_alias[1] + src.mem_disp
                anchor = field_anchor(src, aliases, offset) if dynamic else offset
                _set_alias(aliases, dest_reg, derived(base_alias, offset, dynamic, anchor))
                return
            for obj in objects:
                if obj.kind == "heap":
                    continue
                offset = _relative_offset(obj, instruction, src)
                if offset is not None:
                    _set_alias(aliases, dest_reg, (obj.id, offset, src.mem_index is not None))
                    return
        _set_alias(aliases, dest_reg, None)
        return

    if instruction.mnemonic in {"add", "sub"} and len(instruction.operands) >= 2:
        src = instruction.operands[1]
        current = aliases.get(dest_reg)
        if current is not None and src.kind == "imm" and src.imm is not None:
            delta = src.imm if instruction.mnemonic == "add" else -src.imm
            offset = current[1] + delta
            if current[0] == CONST_OBJECT_ID:
                if dest.size in {4, 8}:
                    offset &= (1 << (dest.size * 8)) - 1
                _set_alias(aliases, dest_reg, (CONST_OBJECT_ID, offset, False))
            else:
                _set_alias(aliases, dest_reg, derived(current, offset, current[2]))
            return
        if instruction.mnemonic == "add" and src.kind == "reg":
            src_alias = aliases.get(_canonical_reg(src.reg) or "")
            if current is not None and src_alias is not None:
                if current[0] == CONST_OBJECT_ID and src_alias[0] != CONST_OBJECT_ID:
                    _set_alias(aliases, dest_reg, derived(src_alias, src_alias[1] + current[1], src_alias[2]))
                    return
                if current[0] != CONST_OBJECT_ID and src_alias[0] == CONST_OBJECT_ID:
                    _set_alias(aliases, dest_reg, derived(current, current[1] + src_alias[1], current[2]))
                    return
            if current is not None and current[0] != CONST_OBJECT_ID:
                _set_alias(aliases, dest_reg, derived(current, current[1], True))
                return
            if src_alias is not None and src_alias[0] != CONST_OBJECT_ID:
                _set_alias(aliases, dest_reg, derived(src_alias, src_alias[1], True))
                return
        _set_alias(aliases, dest_reg, None)
        return

    if instruction.mnemonic in {"inc", "dec"}:
        current = aliases.get(dest_reg)
        if current is not None:
            delta = 1 if instruction.mnemonic == "inc" else -1
            _set_alias(aliases, dest_reg, derived(current, current[1] + delta, True))
        return

    if instruction.mnemonic.startswith("cmov") and len(instruction.operands) >= 2:
        src = instruction.operands[1]
        src_alias = aliases.get(_canonical_reg(src.reg) or "") if src.kind == "reg" else None
        current = aliases.get(dest_reg)
        if current is not None and src_alias is not None and current == src_alias and getattr(current, "anchor", current[1]) == getattr(src_alias, "anchor", src_alias[1]):
            _set_alias(aliases, dest_reg, current)
        else:
            _set_alias(aliases, dest_reg, None)
        return

    if instruction.mnemonic == "xchg" and len(instruction.operands) >= 2:
        other = instruction.operands[1]
        _set_alias(aliases, dest_reg, None)
        if other.kind == "reg":
            _set_alias(aliases, other.reg, None)
        return

    if instruction.mnemonic in {"cdqe", "cltq"}:
        _set_alias(aliases, "rax", None)
        return

    if instruction.mnemonic not in {"cmp", "test", "push"}:
        _set_alias(aliases, dest_reg, None)


def _offset_expr(operand: Operand, static_offset: int | None) -> str:
    base = "unknown" if static_offset is None else f"0x{static_offset:x}"
    if operand.mem_index:
        scaled = operand.mem_index if operand.mem_scale in (0, 1) else f"{operand.mem_index}*{operand.mem_scale}"
        return f"{base}+{scaled}"
    return base


def _field_id(field: FieldCandidate) -> str:
    return f"{field.object_id}:field_{field.offset:x}"


def _field_for_offset(fields: list[FieldCandidate], offset: int) -> FieldCandidate | None:
    candidates = sorted(fields, key=lambda field: field.offset)
    for index in range(len(candidates) - 1, -1, -1):
        field = candidates[index]
        next_offset = candidates[index + 1].offset if index + 1 < len(candidates) else None
        end = None
        if field.size is not None:
            end = field.offset + field.size
        elif next_offset is not None:
            end = next_offset
        if end is None:
            if offset == field.offset:
                return field
        elif field.offset <= offset < end:
            return field
    return None


def _operand_read_write(instruction: Instruction, operand: Operand) -> tuple[bool, bool]:
    access = operand.access
    if access == "read":
        return True, False
    if access == "write":
        return False, True
    if access == "readwrite":
        return True, True
    if instruction.mnemonic.startswith(("cmp", "test")):
        return True, False
    if instruction.operands and instruction.operands[0] is operand:
        if instruction.mnemonic.startswith(("mov", "stos")):
            return False, True
        return True, True
    return True, False


def _build_access(
    instruction: Instruction,
    operand: Operand,
    obj: ObjectCandidate,
    field: FieldCandidate,
    static_offset: int | None,
    access_size: int,
    is_read: bool,
    is_write: bool,
    reason: str,
    force_check: bool = False,
) -> MemoryAccess:
    field_size = field.size
    offset_in_field = None if static_offset is None else static_offset - field.offset
    static_cross = False
    if field_size is not None and static_offset is not None and access_size:
        static_cross = static_offset < field.offset or static_offset + access_size > field.offset + field_size
    indexed_evidence = operand.mem_index is not None or reason.startswith("indexed access")
    independently_bounded_bulk = (
        reason.endswith("bulk access to field address via rdi")
        and access_size == 0
        and field.independent_boundary
        and field.offset > 0
        and static_offset == field.offset
        and is_write
    )
    dynamic_cross = indexed_evidence
    oversize = field_size is not None and access_size > field_size
    may_cross = force_check or static_cross or dynamic_cross or oversize or independently_bounded_bulk
    strong_object = obj.kind == "heap" and obj.size is not None and obj.confidence >= 0.8
    strong_field = field.kind == "array" and field.size is not None and field.confidence >= 0.8
    indexed_width_consistent = field_size is None or access_size <= field_size
    fatal_evidence = independently_bounded_bulk or (indexed_evidence and indexed_width_consistent) or (
        force_check and not indexed_evidence and (static_cross or oversize)
    )
    fatal_read = (
        fatal_evidence
        and is_read
        and not is_write
        and field.kind == "array"
        and access_size in {1, 2, 4, 8}
    )
    strong_access = fatal_evidence and (access_size > 0 or independently_bounded_bulk) and (is_write or fatal_read)
    fatal = strong_object and strong_field and strong_access
    optional = may_cross and not fatal
    access_kind = "readwrite" if is_read and is_write else "write" if is_write else "read"
    return MemoryAccess(
        address=instruction.address,
        instruction=instruction.text,
        operand=MemoryOperand(
            base=operand.mem_base,
            index=operand.mem_index,
            scale=operand.mem_scale,
            disp=operand.mem_disp,
            size=access_size,
            access=access_kind,
            text=operand.text,
            segment=operand.segment,
        ),
        access_size=access_size,
        access_kind=access_kind,
        section=instruction.section,
        symbol=instruction.symbol,
        object_id=obj.id,
        field_id=_field_id(field),
        normalized_offset=offset_in_field,
        confidence=field.confidence,
        reason=reason,
        instr_addr=instruction.address,
        access_expr=operand.text,
        is_read=is_read,
        is_write=is_write,
        offset_expr=_offset_expr(operand, static_offset),
        static_offset=static_offset,
        may_cross_field=may_cross,
        needs_check=may_cross,
        fatal_check=fatal,
        optional_warning=optional,
    )


def _plt_stub_map(image: BinaryInfo) -> dict[int, str]:
    symbols = [reloc.symbol_name for reloc in image.relocations if reloc.is_plt and reloc.symbol_name]
    mapping: dict[int, str] = {}
    plt = image.section_by_name(".plt")
    if plt is not None:
        for index, symbol in enumerate(symbols):
            mapping[plt.address + 16 + index * 16] = symbol
    plt_sec = image.section_by_name(".plt.sec")
    if plt_sec is not None:
        for index, symbol in enumerate(symbols):
            mapping[plt_sec.address + index * 16] = symbol
    return mapping


def _call_target_name(image: BinaryInfo, instruction: Instruction, plt_map: dict[int, str]) -> str | None:
    if instruction.mnemonic == "jmp":
        if instruction.operands:
            target = instruction.operands[0]
            if target.kind == "imm" and target.imm in plt_map:
                name = canonical_import_name(plt_map[target.imm]) or plt_map[target.imm]
                return name if name in BULK_ROUTINES else None
        return None
    if instruction.mnemonic != "call":
        return None
    for routine in BULK_ROUTINES:
        if routine in instruction.op_str:
            return routine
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


def _instruction_writes_reg(instruction: Instruction, register: str) -> bool:
    return bool(instruction.operands and instruction.operands[0].kind == "reg" and _reg_matches(instruction.operands[0].reg, register))


def _const_arg_before(group: list[Instruction], call_index: int, register: str, window: int = 24) -> int | None:
    for instruction in reversed(group[max(0, call_index - window):call_index]):
        if not _instruction_writes_reg(instruction, register):
            continue
        if instruction.mnemonic == "mov" and len(instruction.operands) >= 2 and instruction.operands[1].kind == "imm":
            return instruction.operands[1].imm
        if instruction.mnemonic == "xor" and len(instruction.operands) >= 2:
            if instruction.operands[1].kind == "reg" and _reg_matches(instruction.operands[1].reg, register):
                return 0
        return None
    return None


def _arg_mem_before(group: list[Instruction], call_index: int, register: str, window: int = 24) -> Operand | None:
    for instruction in reversed(group[max(0, call_index - window):call_index]):
        if not _instruction_writes_reg(instruction, register):
            continue
        if instruction.mnemonic == "lea" and len(instruction.operands) >= 2 and instruction.operands[1].is_memory:
            return instruction.operands[1]
        return None
    return None


def _function_groups(instructions: list[Instruction], functions: list[Function] | None) -> list[tuple[str | None, list[Instruction]]]:
    if functions:
        groups = []
        for function in functions:
            name = function.name or f"sub_{function.start:x}"
            for instruction in function.instructions:
                if instruction.function is None:
                    instruction.function = name
            groups.append((name, function.instructions))
        return groups
    grouped: dict[str | None, list[Instruction]] = defaultdict(list)
    for instruction in instructions:
        grouped[instruction.function].append(instruction)
    return [(name, sorted(group, key=lambda insn: insn.address)) for name, group in grouped.items()]


def _bulk_length(routine: str, group: list[Instruction], call_index: int) -> int:
    if routine in {"memcpy", "memmove", "memset", "strncpy", "memcpy_chk"}:
        return _const_arg_before(group, call_index, "rdx") or 0
    return 0


def _bulk_arg_registers(routine: str) -> list[tuple[str, bool, bool]]:
    if routine == "memset":
        return [("rdi", False, True)]
    if routine in {"memcpy", "memmove", "memcpy_chk"}:
        return [("rdi", False, True), ("rsi", True, False)]
    if routine in {"strcpy", "strncpy"}:
        return [("rdi", False, True), ("rsi", True, False)]
    return []


def recover_memory_accesses(
    image: BinaryInfo,
    objects: list[ObjectCandidate],
    fields: list[FieldCandidate],
    instructions: list[Instruction],
    functions: list[Function] | None = None,
) -> list[MemoryAccess]:
    """Identify memory accesses that need field-sensitive checks or warnings."""
    fields_by_object: dict[str, list[FieldCandidate]] = defaultdict(list)
    for field in fields:
        fields_by_object[field.object_id].append(field)
    objects_by_function: dict[str | None, list[ObjectCandidate]] = defaultdict(list)
    globals_: list[ObjectCandidate] = []
    for obj in objects:
        if obj.kind == "global":
            globals_.append(obj)
        else:
            objects_by_function[obj.function].append(obj)

    result: list[MemoryAccess] = []
    plt_map = _plt_stub_map(image)
    for function_name, group in _function_groups(instructions, functions):
        scoped_objects = objects_by_function.get(function_name, []) + objects_by_function.get(None, []) + globals_
        states = instruction_states(
            scoped_objects, group, _update_aliases,
            {ins.address: _call_target_name(image, ins, plt_map)
             for ins in group if ins.mnemonic == "call"},
        )
        for index, instruction in enumerate(group):
            aliases = dict(states.get(instruction.address, {}))
            first_access = len(result)
            if instruction.mnemonic == "nop":
                _update_aliases(aliases, scoped_objects, instruction)
                continue
            for obj in scoped_objects:
                object_fields = fields_by_object.get(obj.id, [])
                if not object_fields:
                    continue

                for operand in instruction.operands:
                    if not operand.is_memory:
                        continue
                    static_offset, alias_dynamic = _relative_offset_with_alias(obj, instruction, operand, aliases)
                    if static_offset is None:
                        continue
                    anchor = field_anchor(operand, aliases, static_offset)
                    field = _field_for_offset(object_fields, anchor)
                    if field is None:
                        continue
                    if (alias_dynamic and field.size is not None
                            and static_offset >= field.offset + field.size):
                        field = _field_for_offset(object_fields, static_offset)
                        if field is None:
                            continue
                    is_read, is_write = _operand_read_write(instruction, operand)
                    dynamic_array = (operand.mem_index is not None or alias_dynamic) and field.kind == "array"
                    field_size = field.size or 0
                    access_size = operand.size or 0
                    crosses = bool(field.size is not None and access_size and static_offset + access_size > field.offset + field.size)
                    oversize = bool(field.size is not None and access_size > field_size)
                    if not dynamic_array and not crosses and not oversize:
                        reason = "fixed offset field access; no field-sensitive check"
                    elif dynamic_array:
                        reason = "indexed access into array field"
                    elif oversize:
                        reason = "access size exceeds recovered field size"
                    else:
                        reason = "access may cross recovered field boundary"
                    result.append(
                        _build_access(
                            instruction,
                            operand,
                            obj,
                            field,
                            static_offset,
                            access_size,
                            is_read,
                            is_write,
                            reason,
                            force_check=dynamic_array,
                        )
                    )

                routine = _call_target_name(image, instruction, plt_map)
                if routine not in BULK_ROUTINES:
                    continue
                length = _bulk_length(routine, group, index)
                for register, is_read, is_write in _bulk_arg_registers(routine):
                    operand = _arg_mem_before(group, index, register)
                    if obj.kind == "heap":
                        alias = aliases.get(_canonical_reg(register) or "")
                        static_offset = alias[1] if ref_matches(alias, obj.id) else None
                        access_expr = register
                    elif operand is not None:
                        static_offset, _alias_dynamic = _relative_offset_with_alias(obj, instruction, operand, aliases)
                        access_expr = operand.text
                    else:
                        alias = aliases.get(_canonical_reg(register) or "")
                        static_offset = alias[1] if ref_matches(alias, obj.id) else None
                        access_expr = register
                    if static_offset is None:
                        continue
                    field = _field_for_offset(object_fields, static_offset)
                    if field is None:
                        continue
                    if static_offset == 0 and length and length == obj.size:
                        continue
                    bulk_operand = operand or Operand(
                        kind="mem",
                        text=access_expr,
                        size=length,
                        access="write" if is_write else "read",
                        mem_base=register,
                        mem_disp=static_offset,
                    )
                    result.append(
                        _build_access(
                            instruction,
                            bulk_operand,
                            obj,
                            field,
                            static_offset,
                            length,
                            is_read,
                            is_write,
                            f"{routine} bulk access to field address via {register}",
                            force_check=True,
                        )
                    )
            for access in result[first_access:]:
                roots = [(reg, ref[1]) for reg, ref in aliases.items()
                         if not reg.startswith("[") and ref_matches(ref, access.object_id) and not ref[2]]
                if roots:
                    access.live_base_reg, access.live_base_offset = min(roots, key=lambda item: abs(item[1]))
                elif access.object_id and access.object_id.startswith("heap:"):
                    slots = [int(reg[4:-1]) for reg, ref in aliases.items()
                             if reg.startswith("[rbp") and reg.endswith("]") and
                             ref_matches(ref, access.object_id) and ref[1] == 0 and not ref[2]]
                    if slots:
                        access.live_base_stack_disp = min(slots, key=abs)
            _update_aliases(aliases, scoped_objects, instruction)

    return sorted(result, key=lambda access: (access.address, access.object_id or "", access.field_id or "", access.access_expr))


def accesses_to_dict(
    image: BinaryInfo,
    objects: list[ObjectCandidate],
    fields: list[FieldCandidate],
    accesses: list[MemoryAccess],
) -> dict[str, object]:
    fatal = sum(1 for access in accesses if access.fatal_check)
    warning = sum(1 for access in accesses if access.optional_warning)
    skipped = sum(1 for access in accesses if access.may_cross_field and not access.fatal_check)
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
        "check_count": sum(1 for access in accesses if access.needs_check),
        "fatal_check_count": fatal,
        "optional_warning_count": warning,
        "nonfatal_cross_field_count": skipped,
        "check_policy": {
            "fatal_min_field_confidence": 0.8,
            "fatal_min_object_confidence": 0.8,
            "nonfatal_warning_min_field_confidence": 0.5,
            "fatal_requires_heap_object": True,
            "fatal_requires_known_object_size": True,
            "fatal_requires_write_or_high_confidence_indexed_read": True,
            "fatal_requires_indexed_or_static_crossing_evidence": True,
            "bulk_checks_require_static_crossing_to_count_as_fatal": True,
            "oversize_fixed_width_accesses_are_warnings": True,
            "indexed_array_accesses_are_check_candidates": True,
            "bulk_field_accesses_are_check_candidates": True,
        },
        "accesses": dataclass_to_dict(accesses),
    }


def write_accesses_json(
    image: BinaryInfo,
    objects: list[ObjectCandidate],
    fields: list[FieldCandidate],
    accesses: list[MemoryAccess],
    output_path: str | Path = "out/accesses.json",
) -> None:
    write_json(output_path, accesses_to_dict(image, objects, fields, accesses))
