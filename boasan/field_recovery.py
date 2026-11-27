from __future__ import annotations
from .pointer_state import PointerRef, clear_heap_members, derived, entry_aliases, field_anchor, heap_member_key, instruction_states, known_heap_pointer, ref_matches, stack_key

from collections import defaultdict
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .ir import (
    BinaryInfo,
    Field,
    FieldCandidate,
    Function,
    IP_BASE_REGS,
    Instruction,
    MemoryAccess,
    ObjectCandidate,
    ObjectLayout,
    Operand,
    STACK_BASE_REGS,
    dataclass_to_dict,
)
from .metadata import write_json
from .object_recovery import (
    MEMORY_ROUTINES,
    _call_target_name,
    _canonical_reg,
    _const_arg_before,
    _function_instruction_groups,
    _plt_stub_map,
    _reg_matches,
    _rip_target,
)


SCALAR_WIDTHS = {1, 2, 4, 8, 16}


def _returning_call_names(image, group):
    if image is None:
        return None
    plt_map = _plt_stub_map(image)
    return {instruction.address: _call_target_name(image, instruction, plt_map)
            for instruction in group if instruction.mnemonic == "call"}


@dataclass
class _BaseRef:
    kind: str
    register: str | None = None
    stack_base: str | None = None
    stack_disp: int | None = None
    address: int | None = None


@dataclass
class _FieldEvidence:
    object_id: str
    offset: int
    widths: list[int] = field(default_factory=list)
    read_widths: list[int] = field(default_factory=list)
    write_widths: list[int] = field(default_factory=list)
    exact_lengths: list[int] = field(default_factory=list)
    oversized_lengths: list[int] = field(default_factory=list)
    constant_accesses: int = 0
    lea_count: int = 0
    routine_count: int = 0
    indexed_count: int = 0
    pointer_uses: int = 0
    evidence: list[str] = field(default_factory=list)
    ambiguous_boundary: bool = False
    access_sites: list[int] = field(default_factory=list)
    write_sites: list[int] = field(default_factory=list)
    initializations: list[tuple[int, int]] = field(default_factory=list)

    def add_evidence(self, text: str) -> None:
        self.evidence.append(text)


def _addr(address: int) -> str:
    return f"0x{address:x}"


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


def _base_ref_for_object(obj: ObjectCandidate) -> _BaseRef:
    if obj.kind == "global" and obj.allocation_site is not None:
        return _BaseRef(kind="global", address=obj.allocation_site)
    stack_base, stack_disp = _parse_stack_expr(obj.base_expr)
    if stack_base is not None and stack_disp is not None:
        if obj.kind == "heap":
            return _BaseRef(kind="heap_slot", stack_base=stack_base, stack_disp=stack_disp)
        return _BaseRef(kind="stack", stack_base=stack_base, stack_disp=stack_disp)
    return _BaseRef(kind="register", register=_canonical_reg(obj.base_expr))


def _relative_offset(obj: ObjectCandidate, instruction: Instruction, operand: Operand) -> int | None:
    if not operand.is_memory:
        return None
    base_ref = _base_ref_for_object(obj)
    if base_ref.kind == "global":
        target = _rip_target(instruction, operand)
        if target is None or base_ref.address is None:
            return None
        offset = target - base_ref.address
    elif base_ref.kind == "stack":
        if operand.mem_base not in STACK_BASE_REGS or base_ref.stack_base is None or base_ref.stack_disp is None:
            return None
        if not _reg_matches(operand.mem_base, base_ref.stack_base):
            return None
        offset = operand.mem_disp - base_ref.stack_disp
    elif base_ref.kind == "heap_slot":
        return None
    else:
        if base_ref.register is None or operand.mem_base in IP_BASE_REGS:
            return None
        if not _reg_matches(operand.mem_base, base_ref.register):
            return None
        offset = operand.mem_disp

    if offset < 0:
        return None
    if obj.size is not None and offset > obj.size:
        return None
    return offset


def _matches_stack_slot(obj: ObjectCandidate, operand: Operand) -> bool:
    if not operand.is_memory:
        return False
    base_ref = _base_ref_for_object(obj)
    return (
        base_ref.kind == "heap_slot"
        and base_ref.stack_base is not None
        and base_ref.stack_disp is not None
        and operand.mem_base in STACK_BASE_REGS
        and _reg_matches(operand.mem_base, base_ref.stack_base)
        and operand.mem_index is None
        and operand.mem_disp == base_ref.stack_disp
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
        base_ref = _base_ref_for_object(obj)
        if base_ref.kind == "register" and _reg_matches(reg, base_ref.register):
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
            if (obj.kind == "heap" and not obj.id.startswith("heaparg:")
                    and obj.allocation_site == instruction.address):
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
            src_alias = aliases.get(_canonical_reg(src.reg) or "") if src.size in {0, 8} and dest.size in {0, 8} and src.reg == _canonical_reg(src.reg) and dest.reg == dest_reg else None
            _set_alias(aliases, dest_reg, src_alias)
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
                if _matches_stack_slot(obj, src):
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
            _set_alias(aliases, dest_reg, derived(current, current[1] + delta, current[2]))
            return
        if current is not None and instruction.mnemonic == "add":
            _set_alias(aliases, dest_reg, derived(current, current[1], True))
            return
        if instruction.mnemonic == "add" and src.kind == "reg":
            src_alias = aliases.get(_canonical_reg(src.reg) or "")
            if src_alias is not None:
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


def _field_evidence(bucket: dict[tuple[str, int], _FieldEvidence], obj: ObjectCandidate, offset: int) -> _FieldEvidence:
    key = (obj.id, offset)
    if key not in bucket:
        bucket[key] = _FieldEvidence(object_id=obj.id, offset=offset)
    return bucket[key]


def _loaded_field_pointer(
    obj: ObjectCandidate,
    instruction: Instruction,
    aliases: dict[str, tuple[str, int, bool]] | None = None,
) -> tuple[int, str] | None:
    if len(instruction.operands) < 2:
        return None
    dest, src = instruction.operands[0], instruction.operands[1]
    if dest.kind != "reg" or not src.is_memory:
        return None
    if instruction.mnemonic not in {"mov", "movq"}:
        return None
    offset = _relative_offset(obj, instruction, src)
    if offset is None and aliases is not None:
        offset, _dynamic = _alias_relative_offset(obj, src, aliases)
    if offset is None:
        return None
    reg = _canonical_reg(dest.reg)
    return (offset, reg) if reg is not None else None


def _reg_used_as_address(group: list[Instruction], start_index: int, register: str, window: int = 24) -> bool:
    for instruction in group[start_index + 1:start_index + 1 + window]:
        if instruction.mnemonic in {"ret", "call"}:
            break
        if any(operand.is_memory and _reg_matches(operand.mem_base, register) for operand in instruction.operands):
            return True
        if instruction.operands and instruction.operands[0].kind == "reg" and _reg_matches(instruction.operands[0].reg, register):
            break
    return False


def _arg_relative_offset(
    obj: ObjectCandidate,
    group: list[Instruction],
    call_index: int,
    register: str,
    window: int = 24,
) -> int | None:
    base_ref = _base_ref_for_object(obj)
    for instruction in reversed(group[max(0, call_index - window):call_index]):
        if not instruction.operands or instruction.operands[0].kind != "reg":
            continue
        if not _reg_matches(instruction.operands[0].reg, register):
            continue
        if instruction.mnemonic == "lea" and len(instruction.operands) >= 2:
            src = instruction.operands[1]
            if src.is_memory:
                return _relative_offset(obj, instruction, src)
        if instruction.mnemonic == "mov" and len(instruction.operands) >= 2:
            src = instruction.operands[1]
            if src.kind == "reg" and base_ref.kind == "register" and _reg_matches(src.reg, base_ref.register or ""):
                return 0
        return None
    if base_ref.kind == "register" and _reg_matches(register, base_ref.register or ""):
        return 0
    return None


def _routine_length(routine: str, group: list[Instruction], call_index: int) -> int | None:
    if routine in {"memcpy", "memmove", "memset", "strncpy", "memcpy_chk"}:
        direct = _const_arg_before(group, call_index, "rdx")
        return direct if direct is not None else _literal_stack_arg_before(group, call_index, "rdx")
    return None


def _literal_stack_arg_before(
    group: list[Instruction], call_index: int, register: str, window: int = 24,
) -> int | None:
    """Follow a register copy and an unmodified frame slot to a literal length."""
    tracked = _canonical_reg(register)
    slot: tuple[str, int] | None = None
    for instruction in reversed(group[max(0, call_index - window):call_index]):
        if instruction.mnemonic == "call" or instruction.mnemonic.startswith("j"):
            return None
        if not instruction.operands:
            continue
        dest = instruction.operands[0]
        if slot is not None:
            if dest.is_memory and (dest.mem_base, dest.mem_disp) == slot:
                if (instruction.mnemonic == "mov" and len(instruction.operands) >= 2
                        and instruction.operands[1].kind == "imm"):
                    return instruction.operands[1].imm
                return None
            continue
        if dest.kind != "reg" or _canonical_reg(dest.reg) != tracked:
            continue
        if instruction.mnemonic != "mov" or len(instruction.operands) < 2:
            return None
        src = instruction.operands[1]
        if src.kind == "imm":
            return src.imm
        if src.kind == "reg":
            tracked = _canonical_reg(src.reg)
            continue
        if src.is_memory and src.mem_base in {"rbp", "rsp"} and src.mem_index is None:
            slot = (src.mem_base, src.mem_disp)
            continue
        return None
    return None


def _collect_memory_access_evidence(
    bucket: dict[tuple[str, int], _FieldEvidence],
    objects: list[ObjectCandidate],
    group: list[Instruction],
    image: BinaryInfo | None = None,
    whole_object_fill_sites: set[tuple[str, int]] | None = None,
) -> None:
    whole_object_fill_sites = whole_object_fill_sites or set()
    states = instruction_states(objects, group, _update_aliases, _returning_call_names(image, group))
    for index, instruction in enumerate(group):
        aliases = dict(states.get(instruction.address, {}))
        if instruction.mnemonic == "nop":
            _update_aliases(aliases, objects, instruction)
            continue
        for obj in objects:
            if (obj.id, instruction.address) in whole_object_fill_sites:
                continue
            loaded_pointer = _loaded_field_pointer(obj, instruction, aliases)
            if loaded_pointer is not None:
                offset, register = loaded_pointer
                if _reg_used_as_address(group, index, register):
                    evidence = _field_evidence(bucket, obj, offset)
                    evidence.access_sites.append(instruction.address)
                    evidence.pointer_uses += 1
                    evidence.add_evidence(f"{_addr(instruction.address)} loads field pointer used as address")

            for operand in instruction.operands:
                if not operand.is_memory:
                    continue
                offset, alias_dynamic = _relative_offset_with_alias(obj, instruction, operand, aliases)
                if offset is None:
                    continue
                if alias_dynamic:
                    offset = field_anchor(operand, aliases, offset)
                evidence = _field_evidence(bucket, obj, offset)
                evidence.access_sites.append(instruction.address)
                if operand.access in {"write", "readwrite"}:
                    evidence.write_sites.append(instruction.address)
                if instruction.mnemonic == "lea":
                    evidence.lea_count += 1
                    evidence.add_evidence(f"{_addr(instruction.address)} lea field address offset {offset}")
                    continue
                if operand.mem_index is not None or alias_dynamic:
                    evidence.indexed_count += 1
                    if operand.size:
                        evidence.widths.append(operand.size)
                    evidence.add_evidence(f"{_addr(instruction.address)} indexed access {operand.text}")
                    continue
                evidence.constant_accesses += 1
                if operand.size:
                    evidence.widths.append(operand.size)
                    if operand.access in {"read", "readwrite"}:
                        evidence.read_widths.append(operand.size)
                    if operand.access in {"write", "readwrite"}:
                        evidence.write_widths.append(operand.size)
                evidence.add_evidence(f"{_addr(instruction.address)} constant offset access width {operand.size}")
        _update_aliases(aliases, objects, instruction)


def _collect_call_evidence(
    image: BinaryInfo,
    bucket: dict[tuple[str, int], _FieldEvidence],
    objects: list[ObjectCandidate],
    group: list[Instruction],
) -> None:
    plt_map = _plt_stub_map(image)
    states = instruction_states(objects, group, _update_aliases, _returning_call_names(image, group))
    written_members: set[str] = set()
    for index, instruction in enumerate(group):
        aliases = dict(states.get(instruction.address, {}))
        for obj in objects:
            for operand in instruction.operands:
                if operand.is_memory and operand.access in {"write", "readwrite"}:
                    offset, _ = _relative_offset_with_alias(obj, instruction, operand, aliases)
                    if offset is not None and offset > 0:
                        written_members.add(obj.id)
        routine = _call_target_name(image, instruction, plt_map)
        if routine not in MEMORY_ROUTINES:
            _update_aliases(aliases, objects, instruction)
            continue
        arg_registers = ["rdi"]
        if routine in {"memcpy", "memmove", "strcpy", "strncpy"}:
            arg_registers.append("rsi")
        length = _routine_length(routine, group, index)
        for obj in objects:
            for register in arg_registers:
                offset = None if obj.kind == "heap" else _arg_relative_offset(obj, group, index, register)
                if offset is None:
                    alias = aliases.get(_canonical_reg(register) or "")
                    if ref_matches(alias, obj.id):
                        offset = alias[1]
                if offset is None:
                    continue
                evidence = _field_evidence(bucket, obj, offset)
                if offset == 0 and length is not None and length == obj.size:
                    continue
                evidence.access_sites.append(instruction.address)
                if routine == "memset" and register == "rdi" and length:
                    evidence.initializations.append((instruction.address, length))
                evidence.routine_count += 1
                if length is not None:
                    evidence.exact_lengths.append(length)
                    evidence.add_evidence(f"{_addr(instruction.address)} {routine} {register} field length {length}")
                else:
                    evidence.add_evidence(f"{_addr(instruction.address)} {routine} {register} field address")
        _update_aliases(aliases, objects, instruction)


def _collect_fill_evidence(bucket, objects, group, image=None):
    states = instruction_states(objects, group, _update_aliases, _returning_call_names(image, group))
    versions: dict[str, int] = defaultdict(int)
    writes: dict[tuple, list[tuple[int, int, int]]] = defaultdict(list)
    epoch = 0
    for instruction in group:
        aliases = dict(states.get(instruction.address, {}))
        operands = instruction.operands
        if len(operands) >= 2:
            dest, src = operands[:2]
            if dest.is_memory and dest.size >= 8 and src.kind == "reg" and instruction.mnemonic.startswith("mov"):
                for obj in objects:
                    offset, dynamic = _relative_offset_with_alias(obj, instruction, dest, aliases)
                    if offset is not None and not dynamic:
                        key = (obj.id, src.reg, versions[src.reg], epoch)
                        writes[key].append((offset, dest.size, instruction.address))
        if operands and operands[0].kind == "reg" and instruction.mnemonic not in {"cmp", "test"}:
            versions[operands[0].reg] += 1
        if instruction.mnemonic == "call" or instruction.mnemonic.startswith("j"):
            epoch += 1
        _update_aliases(aliases, objects, instruction)
    object_map = {obj.id: obj for obj in objects}
    whole_object_fill_sites: set[tuple[str, int]] = set()
    for key, stores in writes.items():
        runs: list[list[tuple[int, int, int]]] = []
        for store in sorted(stores):
            if runs and store[0] == runs[-1][-1][0] + runs[-1][-1][1]:
                runs[-1].append(store)
            else:
                runs.append([store])
        for run in runs:
            if len(run) < 3:
                continue
            start = run[0][0]
            length = sum(item[1] for item in run)
            obj = object_map[key[0]]
            if start == 0 and obj.size is not None and length == obj.size:
                whole_object_fill_sites.update((obj.id, item[2]) for item in run)
                continue
            evidence = _field_evidence(bucket, obj, start)
            evidence.routine_count += 1
            evidence.exact_lengths.append(length)
            evidence.initializations.append((min(item[2] for item in run), length))
            evidence.add_evidence(f"{_addr(run[0][2])} memset-like repeated-store fill length {length}")
    return whole_object_fill_sites


def _infer_size(
    obj: ObjectCandidate,
    evidence: _FieldEvidence,
    next_offset: int | None,
) -> tuple[int | None, bool, bool]:
    lower_bound = max(evidence.widths) if evidence.widths else 0
    exact_lengths = sorted(set(length for length in evidence.exact_lengths if length is not None and length >= 0))
    conflict = len(exact_lengths) > 1
    overlap = False

    upper_bound: int | None = None
    if next_offset is not None:
        upper_bound = max(0, next_offset - evidence.offset)
    elif obj.size is not None and evidence.offset <= obj.size:
        upper_bound = obj.size - evidence.offset

    if exact_lengths:
        size = exact_lengths[-1]
        if upper_bound is not None and size > upper_bound:
            evidence.oversized_lengths.append(size)
            size = upper_bound
    elif upper_bound is not None:
        size = upper_bound
    elif lower_bound:
        size = lower_bound
    else:
        size = None

    if size is not None and lower_bound and lower_bound > size:
        conflict = True
    if upper_bound is not None and size is not None and size > upper_bound:
        overlap = True
    if obj.size is not None and size is not None and evidence.offset + size > obj.size:
        conflict = True
    return size, conflict, overlap


def _classify(evidence: _FieldEvidence) -> str:
    if evidence.indexed_count or evidence.routine_count:
        return "array"
    if evidence.pointer_uses:
        return "pointer"
    widths = set(evidence.widths)
    if evidence.constant_accesses and widths and widths.issubset(SCALAR_WIDTHS):
        return "scalar"
    return "unknown"


def _ambiguous_trailing_scalar(parent: _FieldEvidence, child: _FieldEvidence, end: int) -> bool:
    widths = set(child.widths)
    return (
        parent.offset < child.offset < end
        and child.constant_accesses == 1
        and not child.routine_count
        and not child.indexed_count
        and len(widths) == 1
        and bool(child.write_sites)
        and child.offset + next(iter(widths)) == end
    )


def _discount_adjacent_aggregate_store(parent: _FieldEvidence, child: _FieldEvidence) -> None:
    span = child.offset - parent.offset
    if (
        span not in SCALAR_WIDTHS
        or parent.routine_count or parent.indexed_count
        or child.routine_count or child.indexed_count
        or span not in parent.read_widths
        or span not in child.read_widths
        or any(width > span for width in parent.read_widths)
        or 2 * span not in parent.write_widths
    ):
        return
    parent.widths = [width for width in parent.widths if width != 2 * span]
    parent.add_evidence(f"wide store spans adjacent scalar reads at {parent.offset} and {child.offset}")


def _confidence(evidence: _FieldEvidence, conflict: bool, overlap: bool, has_following_boundary: bool = False) -> float:
    score = 0.0
    if evidence.constant_accesses or evidence.lea_count or evidence.routine_count or evidence.indexed_count:
        score += 0.2
    if evidence.constant_accesses >= 2:
        score += 0.4
    elif evidence.constant_accesses == 1:
        score += 0.2
    if evidence.widths:
        score += 0.3 if len(set(evidence.widths)) == 1 else 0.1
    if evidence.exact_lengths:
        score += 0.4
    if evidence.routine_count:
        score += 0.4
    if evidence.routine_count and has_following_boundary:
        score += 0.25
    if evidence.indexed_count:
        score += 0.3
    if evidence.pointer_uses:
        score += 0.2
    if conflict:
        score -= 0.3
    if overlap:
        score -= 0.2
    return max(0.0, min(0.99, score))


def _candidate_from_evidence(
    obj: ObjectCandidate,
    evidence: _FieldEvidence,
    next_offset: int | None,
) -> FieldCandidate | None:
    if evidence.offset < 0 or (obj.size is not None and evidence.offset >= obj.size):
        return None
    size, conflict, overlap = _infer_size(obj, evidence, next_offset)
    if size is not None and size <= 0:
        return None
    kind = _classify(evidence)
    confidence = _confidence(evidence, conflict, overlap, next_offset is not None)
    if evidence.ambiguous_boundary or (size is not None and max(evidence.widths, default=0) > size):
        confidence = min(confidence, 0.79)
    if confidence < 0.5:
        return None
    notes = list(dict.fromkeys(evidence.evidence))
    if evidence.ambiguous_boundary:
        notes.append("bulk extent overlaps an isolated byte access; member boundary is ambiguous")
    if conflict:
        notes.append("conflicting field size evidence")
    if overlap:
        notes.append("field overlaps following candidate")
    for length in sorted(set(evidence.oversized_lengths)):
        notes.append(f"bulk length {length} exceeds inferred field bound; size capped for checking")
    return FieldCandidate(
        object_id=obj.id,
        offset=evidence.offset,
        size=size,
        kind=kind,  # type: ignore[arg-type]
        confidence=confidence,
        evidence=notes,
        allow_intra_object_check=kind == "array" and confidence >= 0.8,
        exact_bulk_lengths=tuple(sorted(set(evidence.exact_lengths))),
    )


def _propagate_heap_layouts(
    objects: list[ObjectCandidate],
    candidates: list[FieldCandidate],
) -> list[FieldCandidate]:
    fields_by_object: dict[str, list[FieldCandidate]] = defaultdict(list)
    for field in candidates:
        fields_by_object[field.object_id].append(field)

    objects_by_site: dict[int, list[ObjectCandidate]] = defaultdict(list)
    for obj in objects:
        if obj.kind == "heap" and obj.allocation_site is not None and obj.source_offset == 0:
            objects_by_site[obj.allocation_site].append(obj)

    merged = list(candidates)
    index_by_key = {(field.object_id, field.offset): index for index, field in enumerate(merged)}
    object_by_id = {obj.id: obj for obj in objects}

    for site_objects in objects_by_site.values():
        templates = [
            obj
            for obj in site_objects
            if len(fields_by_object.get(obj.id, [])) >= 2
        ]
        if not templates:
            continue
        template = max(templates, key=lambda obj: (len(fields_by_object.get(obj.id, [])), obj.confidence))
        template_fields = fields_by_object.get(template.id, [])
        for target in site_objects:
            if target.id == template.id:
                continue
            for field in template_fields:
                key = (target.id, field.offset)
                evidence = list(field.evidence)
                evidence.append(f"layout propagated from {template.id}")
                propagated_confidence = min(field.confidence, object_by_id.get(target.id, target).confidence)
                propagated = FieldCandidate(
                    object_id=target.id,
                    offset=field.offset,
                    size=field.size,
                    kind=field.kind,
                    confidence=propagated_confidence,
                    evidence=evidence,
                    allow_intra_object_check=field.allow_intra_object_check and propagated_confidence >= 0.8,
                    independent_boundary=field.independent_boundary,
                    exact_bulk_lengths=field.exact_bulk_lengths,
                )
                existing_index = index_by_key.get(key)
                if existing_index is None:
                    index_by_key[key] = len(merged)
                    merged.append(propagated)
                    continue
                existing = merged[existing_index]
                if field.size is not None and existing.size != field.size and propagated.confidence >= existing.confidence:
                    merged[existing_index] = propagated

    return merged


def _shrink_site_arrays_to_boundaries(
    objects: list[ObjectCandidate],
    candidates: list[FieldCandidate],
) -> list[FieldCandidate]:
    """Use sibling heap objects from the same allocation site as field-boundary hints."""
    object_by_id = {obj.id: obj for obj in objects}
    site_by_object = {
        obj.id: obj.allocation_site
        for obj in objects
        if obj.kind == "heap" and obj.allocation_site is not None and obj.source_offset == 0
    }
    offsets_by_site: dict[int, set[int]] = defaultdict(set)
    member_offsets_by_site: dict[int, set[int]] = defaultdict(set)
    for field in candidates:
        site = site_by_object.get(field.object_id)
        if site is not None:
            offsets_by_site[site].add(field.offset)
            if field.kind in {"scalar", "pointer"} and field.size is not None and field.confidence >= 0.7:
                member_offsets_by_site[site].add(field.offset)
    sorted_offsets = {site: sorted(offsets) for site, offsets in offsets_by_site.items()}
    sorted_members = {site: sorted(offsets) for site, offsets in member_offsets_by_site.items()}

    result: list[FieldCandidate] = []
    for field in candidates:
        obj = object_by_id.get(field.object_id)
        site = site_by_object.get(field.object_id)
        if (
            obj is None
            or site is None
            or field.kind != "array"
            or field.size is None
            or field.size <= 0
        ):
            result.append(field)
            continue
        site_offsets = sorted_offsets.get(site, [])
        next_index = bisect_right(site_offsets, field.offset)
        if next_index == len(site_offsets):
            result.append(field)
            continue
        boundary = site_offsets[next_index]
        bounded_size = boundary - field.offset
        if bounded_size <= 0 or bounded_size > field.size:
            result.append(field)
            continue
        members = sorted_members.get(site, [])
        first_member = bisect_left(members, boundary)
        last_member = bisect_left(members, boundary + 64)
        neighbor_offsets = members[first_member:last_member]
        independent = (
            field.offset > 0 and bounded_size >= 16
            and boundary in neighbor_offsets and len(neighbor_offsets) >= 2
        )
        if not independent and any(length > bounded_size for length in field.exact_bulk_lengths):
            result.append(field)
            continue
        evidence = list(field.evidence)
        if bounded_size < field.size:
            evidence.append(f"array size capped at sibling allocation-site boundary {boundary}")
        if independent:
            evidence.append(f"independent neighboring members establish boundary {boundary}")
        confidence = max(field.confidence, 0.86) if independent else field.confidence
        result.append(
            FieldCandidate(
                object_id=field.object_id,
                offset=field.offset,
                size=bounded_size,
                kind=field.kind,
                confidence=confidence,
                evidence=evidence,
                allow_intra_object_check=field.allow_intra_object_check or independent,
                independent_boundary=field.independent_boundary or independent,
                exact_bulk_lengths=field.exact_bulk_lengths,
            )
        )
    return result


def _demote_reused_heap_slots(
    objects: list[ObjectCandidate],
    candidates: list[FieldCandidate],
) -> list[FieldCandidate]:
    origins_by_slot: dict[tuple[str | None, str], set[int]] = defaultdict(set)
    for obj in objects:
        if (obj.kind == "heap" and obj.allocation_site is not None
                and obj.base_expr.startswith(("[rbp", "[rsp"))
                and not any("calls realloc" in note for note in obj.evidence)):
            origins_by_slot[(obj.function, obj.base_expr)].add(obj.allocation_site)
    ambiguous_ids = {
        obj.id for obj in objects
        if obj.kind == "heap" and obj.allocation_site is not None
        and obj.base_expr.startswith(("[rbp", "[rsp"))
        and len(origins_by_slot[(obj.function, obj.base_expr)]) > 1
    }
    for field in candidates:
        if field.object_id in ambiguous_ids:
            field.confidence = min(field.confidence, 0.79)
            field.allow_intra_object_check = False
            field.evidence.append("shared stack slot has multiple heap allocation origins")
    return candidates


def _seed_subobject_fields(
    objects: list[ObjectCandidate], candidates: list[FieldCandidate],
) -> list[FieldCandidate]:
    by_object: dict[str, list[FieldCandidate]] = defaultdict(list)
    for field in candidates:
        by_object[field.object_id].append(field)
    replacements: dict[tuple[str, int], FieldCandidate] = {}
    for obj in objects:
        if not obj.source_object_id or obj.source_offset <= 0 or obj.size is None:
            continue
        parent_fields = by_object.get(obj.source_object_id, [])
        following = [field for field in parent_fields if field.offset > obj.source_offset]
        if not following:
            continue
        next_parent = min(following, key=lambda field: field.offset)
        parent_distance = next_parent.offset - obj.source_offset
        if (obj.subobject_bound_hint is not None
                and obj.subobject_bound_hint < parent_distance):
            continue
        child_fields = by_object.get(obj.id, [])
        child_array = next((field for field in child_fields
                            if field.offset == 0 and field.kind == "array"), None)
        if (child_array is None or next_parent.confidence < 0.5
                or not 4 <= parent_distance < obj.size):
            continue
        confidence = min(0.89, obj.confidence)
        if confidence < 0.8:
            continue
        replacements[(obj.id, 0)] = FieldCandidate(
            object_id=obj.id,
            offset=0,
            size=parent_distance,
            kind="array",
            confidence=confidence,
            evidence=[
                f"callee pointer is parent {obj.source_object_id}+0x{obj.source_offset:x}",
                f"parent has independent field evidence at +0x{next_parent.offset:x}",
                *child_array.evidence,
            ],
            allow_intra_object_check=True,
        )
    return [replacements.pop((field.object_id, field.offset), field) for field in candidates] + list(replacements.values())


def recover_field_candidates(
    image: BinaryInfo,
    objects: list[ObjectCandidate],
    instructions: list[Instruction],
    functions: list[Function] | None = None,
) -> list[FieldCandidate]:
    """Recover sanitizer-oriented field ranges for object candidates."""
    bucket: dict[tuple[str, int], _FieldEvidence] = {}
    object_by_function: dict[str | None, list[ObjectCandidate]] = defaultdict(list)
    globals_: list[ObjectCandidate] = []
    for obj in objects:
        if obj.kind == "global":
            globals_.append(obj)
        else:
            object_by_function[obj.function].append(obj)

    for function_name, group in _function_instruction_groups(instructions, functions):
        scoped_objects = object_by_function.get(function_name, []) + object_by_function.get(None, []) + globals_
        if not scoped_objects:
            continue
        whole_object_fill_sites = _collect_fill_evidence(bucket, scoped_objects, group, image)
        _collect_memory_access_evidence(
            bucket, scoped_objects, group, image, whole_object_fill_sites,
        )
        _collect_call_evidence(image, bucket, scoped_objects, group)

    by_object: dict[str, list[_FieldEvidence]] = defaultdict(list)
    for evidence in bucket.values():
        by_object[evidence.object_id].append(evidence)

    candidates: list[FieldCandidate] = []
    object_map = {obj.id: obj for obj in objects}
    for object_id, evidences in by_object.items():
        obj = object_map.get(object_id)
        if obj is None:
            continue
        ordered = sorted(evidences, key=lambda item: item.offset)
        ordered = [item for item in ordered if item.constant_accesses or item.routine_count
                   or item.indexed_count or item.pointer_uses]
        # Later accesses within an initialized region need not denote members.
        # Preserve boundaries that were independently accessed before the fill.
        ordered = [child for child in ordered if not any(
            parent.offset < child.offset < parent.offset + length
            and child.access_sites and min(child.access_sites) > site
            for parent in ordered for site, length in parent.initializations
        )]
        ordered = [child for index, child in enumerate(ordered) if not (
            index > 0 and set(child.widths) == {1} and not child.write_sites
            and not child.lea_count and not child.routine_count and not child.indexed_count
            and (ordered[index - 1].routine_count or ordered[index - 1].indexed_count)
        )]
        for parent in ordered:
            end = parent.offset + max(parent.exact_lengths, default=0)
            parent.ambiguous_boundary = any(
                parent.offset < child.offset < end and child.constant_accesses == 1
                and ((set(child.widths) == {1} and not child.routine_count)
                     or _ambiguous_trailing_scalar(parent, child, end))
                for child in ordered
            )
            if (parent.routine_count and not parent.constant_accesses
                    and not parent.indexed_count and any(
                        parent.offset < child.offset < end and not child.write_sites
                        and not child.routine_count and not child.indexed_count
                        for child in ordered)):
                parent.ambiguous_boundary = True
                parent.add_evidence("constant copy may cover a containing aggregate; boundary has only read evidence")
        # Interior helper pointers are not independent member boundaries when a
        # longer initialization covers them and no fixed-width member supports them.
        ordered = [item for item in ordered if not any(
            parent.offset < item.offset < parent.offset + max(parent.exact_lengths, default=0)
            and item.constant_accesses == 0 and item.indexed_count == 0
            for parent in ordered
        )]
        for index in range(len(ordered) - 1):
            _discount_adjacent_aggregate_store(ordered[index], ordered[index + 1])
        for index, evidence in enumerate(ordered):
            next_offset = ordered[index + 1].offset if index + 1 < len(ordered) else None
            candidate = _candidate_from_evidence(obj, evidence, next_offset)
            if candidate is not None:
                candidates.append(candidate)

    candidates = _propagate_heap_layouts(objects, candidates)
    candidates = _shrink_site_arrays_to_boundaries(objects, candidates)
    candidates = _seed_subobject_fields(objects, candidates)
    candidates = _demote_reused_heap_slots(objects, candidates)
    return sorted(candidates, key=lambda field: (field.object_id, field.offset))


def fields_to_dict(
    image: BinaryInfo,
    objects: list[ObjectCandidate],
    fields: list[FieldCandidate],
) -> dict[str, object]:
    high = sum(1 for field in fields if field.confidence >= 0.8)
    medium = sum(1 for field in fields if 0.5 <= field.confidence < 0.8)
    low = sum(1 for field in fields if field.confidence < 0.5)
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
        "checkable_array_field_count": sum(1 for field in fields if field.allow_intra_object_check),
        "confidence_bands": {
            "high": high,
            "medium": medium,
            "low": low,
        },
        "check_policy": {
            "fatal_field_check_min_confidence": 0.8,
            "warning_field_min_confidence": 0.5,
            "array_field_requires_confidence": 0.8,
            "fatal_policy": "heap-only known-size indexed/bulk checks, including high-confidence indexed reads",
        },
        "objects": dataclass_to_dict(objects),
        "fields": dataclass_to_dict(fields),
    }


def write_fields_json(
    image: BinaryInfo,
    objects: list[ObjectCandidate],
    fields: list[FieldCandidate],
    output_path: str | Path = "out/fields.json",
) -> None:
    write_json(output_path, fields_to_dict(image, objects, fields))


# ---------------------------------------------------------------------------
# Legacy field-boundary recovery used by the earlier instrumentation MVP.
# ---------------------------------------------------------------------------


def _field_confidence(object_confidence: float, access_count: int, has_next_boundary: bool) -> float:
    confidence = min(0.95, object_confidence)
    confidence += min(0.12, access_count * 0.03)
    if has_next_boundary:
        confidence += 0.12
    return min(0.98, confidence)


def _assign_field(access: MemoryAccess, fields: list[Field]) -> None:
    if access.normalized_offset is None:
        return
    for field in fields:
        if field.offset <= access.normalized_offset < field.end:
            access.field_id = field.field_id
            access.confidence = max(access.confidence, field.confidence)
            access.reason = "field boundary recovered from fixed offsets"
            return


def recover_fields(
    objects: list[ObjectLayout],
    accesses: Iterable[MemoryAccess],
) -> list[ObjectLayout]:
    """Infer field boundaries from distinct access offsets inside objects."""
    by_object: dict[str, list[MemoryAccess]] = defaultdict(list)
    for access in accesses:
        if access.object_id is not None and access.normalized_offset is not None:
            by_object[access.object_id].append(access)

    for obj in objects:
        grouped: dict[int, list[MemoryAccess]] = defaultdict(list)
        for access in by_object.get(obj.object_id, []):
            grouped[int(access.normalized_offset)].append(access)
        offsets = sorted(grouped)
        fields: list[Field] = []
        for index, offset in enumerate(offsets):
            evidence = grouped[offset]
            next_offset = offsets[index + 1] if index + 1 < len(offsets) else None
            max_observed_size = max(max(access.access_size, 1) for access in evidence)
            if next_offset is None:
                size = max_observed_size
            else:
                size = max(1, min(max_observed_size, next_offset - offset))
            field_id = f"{obj.object_id}:field_{offset:x}"
            fields.append(
                Field(
                    field_id=field_id,
                    object_id=obj.object_id,
                    offset=offset,
                    size=size,
                    confidence=_field_confidence(obj.confidence, len(evidence), next_offset is not None),
                    access_count=len(evidence),
                    access_sizes=sorted({access.access_size for access in evidence}),
                    evidence_addresses=sorted({access.address for access in evidence}),
                )
            )
        obj.fields = fields
        for access in by_object.get(obj.object_id, []):
            _assign_field(access, fields)
    return objects


def field_for_access(access: MemoryAccess, objects: Iterable[ObjectLayout]) -> Field | None:
    if access.object_id is None or access.normalized_offset is None:
        return None
    for obj in objects:
        if obj.object_id != access.object_id:
            continue
        for field in obj.fields:
            if field.offset <= access.normalized_offset < field.end:
                return field
    return None
