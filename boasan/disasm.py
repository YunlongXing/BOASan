from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .ir import BinaryInfo, Function, Instruction, MemoryOperand, Operand, Section, dataclass_to_dict
from .metadata import write_json


def _format_disp(disp: int) -> str:
    if disp == 0:
        return ""
    sign = "+" if disp > 0 else "-"
    return f"{sign}0x{abs(disp):x}"


def _operand_text(base: str | None, index: str | None, scale: int, disp: int) -> str:
    pieces: list[str] = []
    if base:
        pieces.append(base)
    if index:
        scaled = index if scale in (0, 1) else f"{index}*{scale}"
        pieces.append(scaled)
    inner = "+".join(pieces)
    if disp:
        inner = f"{inner}{_format_disp(disp)}" if inner else f"0x{disp:x}"
    return f"[{inner or '0'}]"


def _access_name(access_bits: int) -> str:
    from capstone import CS_AC_READ, CS_AC_WRITE

    if access_bits & CS_AC_READ and access_bits & CS_AC_WRITE:
        return "readwrite"
    if access_bits & CS_AC_WRITE:
        return "write"
    if access_bits & CS_AC_READ:
        return "read"
    return "unknown"


def _is_ret(instruction: Instruction) -> bool:
    return instruction.mnemonic.startswith("ret")


def _is_call(instruction: Instruction) -> bool:
    return instruction.mnemonic == "call"


def _is_unconditional_jump(instruction: Instruction) -> bool:
    return instruction.mnemonic == "jmp"


def _is_conditional_jump(instruction: Instruction) -> bool:
    return instruction.mnemonic.startswith("j") and instruction.mnemonic != "jmp"


def _direct_target(instruction: Instruction) -> int | None:
    if not instruction.operands:
        return None
    first = instruction.operands[0]
    if first.kind == "imm":
        return first.imm
    return None


def _is_prologue(instructions: list[Instruction], index: int) -> bool:
    if index + 1 >= len(instructions):
        return False
    first = instructions[index]
    second = instructions[index + 1]
    return (
        first.mnemonic == "push"
        and first.op_str == "rbp"
        and second.mnemonic == "mov"
        and second.op_str.replace(" ", "") == "rbp,rsp"
    )


def _instruction_after(instructions: list[Instruction], index: int) -> int | None:
    if index + 1 >= len(instructions):
        return None
    return instructions[index + 1].address


class Disassembler:
    def __init__(self) -> None:
        try:
            from capstone import CS_ARCH_X86, CS_MODE_64, Cs
        except ImportError as exc:
            raise RuntimeError("capstone is required: pip install capstone") from exc

        self._cs = Cs(CS_ARCH_X86, CS_MODE_64)
        self._cs.detail = True
        self._cs.skipdata = True

    def disassemble_section(
        self,
        section: Section,
        image: BinaryInfo | None = None,
        *,
        max_instructions: int | None = None,
        max_bytes: int | None = None,
    ) -> list[Instruction]:
        instructions: list[Instruction] = []
        data = section.data[:max_bytes] if max_bytes is not None and max_bytes > 0 else section.data
        for insn in self._cs.disasm(data, section.address):
            symbol = image.nearest_symbol(insn.address).name if image else None
            operands = self._operands(insn)
            memory_operands = [
                operand.to_memory_operand()
                for operand in operands
                if operand.is_memory
            ]
            primary = memory_operands[0] if memory_operands else None
            instructions.append(
                Instruction(
                    address=int(insn.address),
                    size=int(insn.size),
                    mnemonic=str(insn.mnemonic),
                    op_str=str(insn.op_str),
                    operands=operands,
                    reads_memory=any(op.access in {"read", "readwrite", "unknown"} for op in operands if op.is_memory),
                    writes_memory=any(op.access in {"write", "readwrite"} for op in operands if op.is_memory),
                    mem_base=primary.base if primary else None,
                    mem_index=primary.index if primary else None,
                    mem_scale=primary.scale if primary else 1,
                    mem_disp=primary.disp if primary else 0,
                    access_size=primary.size if primary else 0,
                    function=symbol,
                    bytes_hex=bytes(insn.bytes).hex(),
                    section=section.name,
                    symbol=symbol,
                    memory_operands=memory_operands,
                    registers_written=[insn.reg_name(reg) for reg in insn.regs_access()[1]],
                )
            )
            if max_instructions is not None and max_instructions > 0 and len(instructions) >= max_instructions:
                break
        return instructions

    def disassemble_image(
        self,
        image: BinaryInfo,
        *,
        max_instructions: int | None = None,
        max_text_bytes: int | None = None,
    ) -> list[Instruction]:
        text = image.section_by_name(".text")
        sections = [text] if text is not None else image.executable_sections()
        instructions: list[Instruction] = []
        remaining_instructions = max_instructions
        remaining_bytes = max_text_bytes
        for section in sections:
            if section is not None and section.data:
                section_instructions = self.disassemble_section(
                    section,
                    image=image,
                    max_instructions=remaining_instructions,
                    max_bytes=remaining_bytes,
                )
                instructions.extend(section_instructions)
                if remaining_instructions is not None and remaining_instructions > 0:
                    remaining_instructions -= len(section_instructions)
                    if remaining_instructions <= 0:
                        break
                if remaining_bytes is not None and remaining_bytes > 0:
                    remaining_bytes -= len(section.data)
                    if remaining_bytes <= 0:
                        break
        return sorted(instructions, key=lambda insn: insn.address)

    def _operands(self, insn: object) -> list[Operand]:
        from capstone import x86_const

        X86_OP_FP = getattr(x86_const, "X86_OP_FP", -1)
        X86_OP_IMM = x86_const.X86_OP_IMM
        X86_OP_INVALID = x86_const.X86_OP_INVALID
        X86_OP_MEM = x86_const.X86_OP_MEM
        X86_OP_REG = x86_const.X86_OP_REG

        operands: list[Operand] = []
        for operand in getattr(insn, "operands", []):
            access = _access_name(int(getattr(operand, "access", 0)))
            size = int(getattr(operand, "size", 0))
            if operand.type == X86_OP_MEM:
                mem = operand.mem
                base = insn.reg_name(mem.base) if mem.base else None
                index = insn.reg_name(mem.index) if mem.index else None
                segment = insn.reg_name(mem.segment) if mem.segment else None
                scale = int(mem.scale) if mem.scale else 1
                disp = int(mem.disp)
                operands.append(
                    Operand(
                        kind="mem",
                        text=_operand_text(base, index, scale, disp),
                        size=size,
                        access=access,
                        mem_base=base,
                        mem_index=index,
                        mem_scale=scale,
                        mem_disp=disp,
                        segment=segment,
                    )
                )
            elif operand.type == X86_OP_REG:
                reg = insn.reg_name(operand.reg)
                operands.append(
                    Operand(
                        kind="reg",
                        text=reg,
                        size=size,
                        access=access,
                        reg=reg,
                    )
                )
            elif operand.type == X86_OP_IMM:
                imm = int(operand.imm)
                operands.append(
                    Operand(
                        kind="imm",
                        text=f"0x{imm:x}" if imm >= 0 else f"-0x{abs(imm):x}",
                        size=size,
                        access=access,
                        imm=imm,
                    )
                )
            elif operand.type == X86_OP_FP:
                operands.append(
                    Operand(
                        kind="fp",
                        text=str(getattr(operand, "fp", "")),
                        size=size,
                        access=access,
                    )
                )
            elif operand.type != X86_OP_INVALID:
                operands.append(
                    Operand(
                        kind="unknown",
                        text="",
                        size=size,
                        access=access,
                    )
                )
        if (len(operands) >= 2 and operands[0].is_memory
                and insn.mnemonic.startswith(("mov", "vmov"))):
            operands[0].access = "write"
        return operands


def disassemble_image(
    image: BinaryInfo,
    *,
    max_instructions: int | None = None,
    max_text_bytes: int | None = None,
) -> list[Instruction]:
    return Disassembler().disassemble_image(
        image,
        max_instructions=max_instructions,
        max_text_bytes=max_text_bytes,
    )


def _symbol_function_starts(image: BinaryInfo) -> dict[int, tuple[str | None, int]]:
    text = image.section_by_name(".text")
    text_start = text.address if text else image.text_base
    text_end = text_start + (text.size if text else len(image.text_bytes))
    functions: dict[int, tuple[str | None, int]] = {}
    for symbol in image.symbols:
        if symbol.kind != "STT_FUNC" or symbol.is_import:
            continue
        if symbol.address < text_start or symbol.address >= text_end:
            continue
        if symbol.size < 0:
            continue
        functions[symbol.address] = (symbol.name, symbol.address + symbol.size if symbol.size else 0)
    return functions


def _heuristic_function_starts(image: BinaryInfo, instructions: list[Instruction]) -> dict[int, tuple[str | None, int]]:
    if not instructions:
        return {}
    address_set = {instruction.address for instruction in instructions}
    text_start = instructions[0].address
    text_end = instructions[-1].address + instructions[-1].size
    starts: set[int] = {text_start}
    if image.entry in address_set:
        starts.add(image.entry)

    for index, instruction in enumerate(instructions):
        if _is_call(instruction):
            target = _direct_target(instruction)
            if target in address_set:
                starts.add(target)
        if _is_prologue(instructions, index):
            starts.add(instruction.address)

    return {
        start: (f"sub_{start:x}", 0)
        for start in sorted(starts)
        if text_start <= start < text_end
    }


def _merge_function_starts(
    symbol_starts: dict[int, tuple[str | None, int]],
    heuristic_starts: dict[int, tuple[str | None, int]],
) -> dict[int, tuple[str | None, int]]:
    """Merge symbol and heuristic starts without splitting known symbol bodies."""
    merged = dict(symbol_starts)
    symbol_ranges = [
        (start, explicit_end)
        for start, (_name, explicit_end) in symbol_starts.items()
        if explicit_end and explicit_end > start
    ]
    for start, value in heuristic_starts.items():
        if start in merged:
            continue
        if any(symbol_start < start < symbol_end for symbol_start, symbol_end in symbol_ranges):
            continue
        merged[start] = value
    return merged


def _find_function_end(
    instructions: list[Instruction],
    start: int,
    next_start: int | None,
    explicit_end: int,
) -> int:
    if explicit_end and explicit_end > start:
        return explicit_end
    start_index = next((index for index, insn in enumerate(instructions) if insn.address >= start), None)
    if start_index is None:
        return next_start or start
    limit = next_start or (instructions[-1].address + instructions[-1].size)
    for instruction in instructions[start_index:]:
        if instruction.address >= limit:
            break
        if _is_ret(instruction):
            return instruction.address + instruction.size
    return limit


def _instructions_in_range(instructions: list[Instruction], start: int, end: int) -> list[Instruction]:
    return [instruction for instruction in instructions if start <= instruction.address < end]


def build_cfg(instructions: Iterable[Instruction]):
    """Build a simple direct-control-flow CFG for a function or instruction list."""
    try:
        import networkx as nx
    except ImportError as exc:
        raise RuntimeError("networkx is required: pip install networkx") from exc

    ordered = sorted(instructions, key=lambda insn: insn.address)
    graph = nx.DiGraph()
    address_set = {insn.address for insn in ordered}
    for index, instruction in enumerate(ordered):
        graph.add_node(instruction.address, instruction=instruction)
        target = _direct_target(instruction)
        if target in address_set and (_is_conditional_jump(instruction) or _is_unconditional_jump(instruction)):
            graph.add_edge(instruction.address, target, kind="branch")
        if _is_ret(instruction) or _is_unconditional_jump(instruction):
            continue
        next_address = _instruction_after(ordered, index)
        if next_address is not None:
            graph.add_edge(instruction.address, next_address, kind="fallthrough")
    return graph


def build_linear_cfg(instructions: Iterable[Instruction]):
    """Backward-compatible alias; now returns the direct CFG."""
    return build_cfg(instructions)


def recover_functions(
    image: BinaryInfo,
    instructions: Iterable[Instruction],
    *,
    max_cfg_nodes: int | None = None,
) -> list[Function]:
    ordered = sorted(instructions, key=lambda insn: insn.address)
    if not ordered:
        return []

    symbol_starts = _symbol_function_starts(image)
    heuristic_starts = _heuristic_function_starts(image, ordered)
    starts = _merge_function_starts(symbol_starts, heuristic_starts)
    if symbol_starts and heuristic_starts:
        source = "symbol+heuristic"
    elif symbol_starts:
        source = "symbol"
    else:
        source = "heuristic"

    sorted_starts = sorted(starts)
    functions: list[Function] = []
    for index, start in enumerate(sorted_starts):
        name, explicit_end = starts[start]
        next_start = sorted_starts[index + 1] if index + 1 < len(sorted_starts) else None
        end = _find_function_end(ordered, start, next_start, explicit_end)
        function_instructions = _instructions_in_range(ordered, start, end)
        if not function_instructions:
            continue
        cfg = None
        if max_cfg_nodes is None or max_cfg_nodes <= 0 or len(function_instructions) <= max_cfg_nodes:
            cfg = build_cfg(function_instructions)
        function = Function(
            start=start,
            end=end,
            instructions=function_instructions,
            cfg=cfg,
            name=name,
            source=source,
        )
        function_name = name or f"sub_{start:x}"
        for instruction in function.instructions:
            instruction.function = function_name
            if instruction.symbol is None:
                instruction.symbol = function_name
        functions.append(function)
    return functions


def _cfg_to_jsonable(cfg: Any) -> dict[str, Any]:
    return {
        "nodes": [int(node) for node in cfg.nodes],
        "edges": [
            {
                "src": int(src),
                "dst": int(dst),
                "kind": attrs.get("kind", "unknown"),
            }
            for src, dst, attrs in cfg.edges(data=True)
        ],
    }


def _function_to_dict(function: Function) -> dict[str, Any]:
    data = dataclass_to_dict(function)
    data["cfg"] = _cfg_to_jsonable(function.cfg) if function.cfg is not None else {"nodes": [], "edges": []}
    return data


def disassembly_to_dict(image: BinaryInfo, instructions: list[Instruction], functions: list[Function]) -> dict[str, Any]:
    return {
        "binary": {
            "path": image.path,
            "arch": image.arch,
            "entry": image.entry,
            "text_base": image.text_base,
            "text_size": len(image.text_bytes),
            "is_pie": image.is_pie,
        },
        "instructions": dataclass_to_dict(instructions),
        "functions": [_function_to_dict(function) for function in functions],
    }


def write_disasm_json(
    image: BinaryInfo,
    instructions: list[Instruction],
    functions: list[Function],
    output_path: str | Path = "out/disasm.json",
) -> None:
    write_json(output_path, disassembly_to_dict(image, instructions, functions))


def disassemble_and_recover(
    image: BinaryInfo,
    *,
    max_cfg_nodes: int | None = None,
    max_disasm_instructions: int | None = None,
    max_text_bytes: int | None = None,
) -> tuple[list[Instruction], list[Function]]:
    instructions = disassemble_image(
        image,
        max_instructions=max_disasm_instructions,
        max_text_bytes=max_text_bytes,
    )
    functions = recover_functions(image, instructions, max_cfg_nodes=max_cfg_nodes)
    return instructions, functions
