from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal


STACK_BASE_REGS = {"rbp", "rsp", "ebp", "esp"}
IP_BASE_REGS = {"rip", "eip"}


@dataclass
class SectionInfo:
    name: str
    address: int
    offset: int
    size: int
    flags: int
    section_type: str = ""
    data: bytes = b""

    @property
    def executable(self) -> bool:
        return bool(self.flags & 0x4)

    @property
    def writable(self) -> bool:
        return bool(self.flags & 0x1)

    @property
    def allocated(self) -> bool:
        return bool(self.flags & 0x2)


@dataclass
class SymbolInfo:
    name: str
    address: int
    size: int
    kind: str
    bind: str
    section: str | None = None
    is_import: bool = False
    is_plt: bool = False
    is_got: bool = False
    raw_name: str | None = None


@dataclass
class RelocInfo:
    section: str
    offset: int
    reloc_type: str
    symbol_name: str | None
    addend: int | None = None
    target_section: str | None = None
    is_plt: bool = False
    is_got: bool = False


@dataclass
class BinaryInfo:
    path: str
    arch: str
    entry: int
    text_base: int
    text_bytes: bytes
    sections: list[SectionInfo] = field(default_factory=list)
    symbols: list[SymbolInfo] = field(default_factory=list)
    relocations: list[RelocInfo] = field(default_factory=list)
    imported_functions: set[str] = field(default_factory=set)
    is_elf: bool = True
    is_x86_64: bool = True
    is_pie: bool = False
    is_pic: bool = False

    def executable_sections(self) -> list[SectionInfo]:
        return [section for section in self.sections if section.executable and section.data]

    def section_by_name(self, name: str) -> SectionInfo | None:
        for section in self.sections:
            if section.name == name:
                return section
        return None

    def nearest_symbol(self, address: int) -> SymbolInfo | None:
        candidates = [
            sym
            for sym in self.symbols
            if sym.address <= address and (sym.size == 0 or address < sym.address + sym.size)
        ]
        if not candidates:
            candidates = [sym for sym in self.symbols if sym.address <= address]
        if not candidates:
            return None
        return max(candidates, key=lambda sym: sym.address)


Section = SectionInfo
Symbol = SymbolInfo
ELFImage = BinaryInfo


@dataclass
class Operand:
    kind: str
    text: str
    size: int = 0
    access: str = "unknown"
    reg: str | None = None
    imm: int | None = None
    mem_base: str | None = None
    mem_index: str | None = None
    mem_scale: int = 1
    mem_disp: int = 0
    segment: str | None = None

    @property
    def is_memory(self) -> bool:
        return self.kind == "mem"

    def to_memory_operand(self) -> "MemoryOperand":
        return MemoryOperand(
            base=self.mem_base,
            index=self.mem_index,
            scale=self.mem_scale,
            disp=self.mem_disp,
            size=self.size,
            access=self.access,
            text=self.text,
            segment=self.segment,
        )


@dataclass
class MemoryOperand:
    base: str | None
    index: str | None
    scale: int
    disp: int
    size: int
    access: str
    text: str
    segment: str | None = None

    @property
    def fixed_offset(self) -> bool:
        return self.index is None

    @property
    def is_ip_relative(self) -> bool:
        return self.base in IP_BASE_REGS


@dataclass
class Instruction:
    address: int
    size: int
    mnemonic: str
    op_str: str
    operands: list[Operand] = field(default_factory=list)
    reads_memory: bool = False
    writes_memory: bool = False
    mem_base: str | None = None
    mem_index: str | None = None
    mem_scale: int = 1
    mem_disp: int = 0
    access_size: int = 0
    function: str | None = None
    bytes_hex: str = ""
    section: str = ".text"
    symbol: str | None = None
    memory_operands: list[MemoryOperand] = field(default_factory=list)
    registers_written: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.memory_operands and self.operands:
            self.memory_operands = [
                operand.to_memory_operand()
                for operand in self.operands
                if operand.is_memory
            ]
        if not self.operands and self.memory_operands:
            self.operands = [
                Operand(
                    kind="mem",
                    text=operand.text,
                    size=operand.size,
                    access=operand.access,
                    mem_base=operand.base,
                    mem_index=operand.index,
                    mem_scale=operand.scale,
                    mem_disp=operand.disp,
                    segment=operand.segment,
                )
                for operand in self.memory_operands
            ]
        if self.symbol and self.function is None:
            self.function = self.symbol

        memory_operands = [operand for operand in self.operands if operand.is_memory]
        if memory_operands:
            if not self.reads_memory:
                self.reads_memory = any(operand.access in {"read", "readwrite", "unknown"} for operand in memory_operands)
            if not self.writes_memory:
                self.writes_memory = any(operand.access in {"write", "readwrite"} for operand in memory_operands)
            primary = memory_operands[0]
            if self.mem_base is None:
                self.mem_base = primary.mem_base
            if self.mem_index is None:
                self.mem_index = primary.mem_index
            if self.mem_scale == 1:
                self.mem_scale = primary.mem_scale
            if self.mem_disp == 0:
                self.mem_disp = primary.mem_disp
            if self.access_size == 0:
                self.access_size = primary.size

    @property
    def text(self) -> str:
        if self.op_str:
            return f"{self.mnemonic} {self.op_str}"
        return self.mnemonic


@dataclass
class Function:
    start: int
    end: int
    instructions: list[Instruction] = field(default_factory=list)
    cfg: Any | None = None
    name: str | None = None
    source: str = "heuristic"


@dataclass
class ObjectCandidate:
    id: str
    kind: Literal["heap", "stack", "global", "unknown"]
    base_expr: str
    size: int | None
    function: str | None
    allocation_site: int | None
    confidence: float
    evidence: list[str] = field(default_factory=list)
    source_object_id: str | None = None
    source_offset: int = 0
    subobject_bound_hint: int | None = None


@dataclass
class FieldCandidate:
    object_id: str
    offset: int
    size: int | None
    kind: Literal["scalar", "pointer", "array", "unknown"]
    confidence: float
    evidence: list[str] = field(default_factory=list)
    allow_intra_object_check: bool = False
    independent_boundary: bool = False
    exact_bulk_lengths: tuple[int, ...] = ()


@dataclass
class InstrumentationPoint:
    instr_addr: int
    kind: Literal["field_check", "bulk_check", "object_register"]
    before_or_after: Literal["before", "after"]
    runtime_call: str
    args: list[str]
    reason: str


@dataclass
class MemoryAccess:
    address: int
    instruction: str
    operand: MemoryOperand
    access_size: int
    access_kind: str
    section: str
    symbol: str | None = None
    object_id: str | None = None
    field_id: str | None = None
    normalized_offset: int | None = None
    confidence: float = 0.0
    reason: str = ""
    instr_addr: int | None = None
    access_expr: str = ""
    is_read: bool = False
    is_write: bool = False
    offset_expr: str = ""
    static_offset: int | None = None
    may_cross_field: bool = False
    needs_check: bool = False
    fatal_check: bool = False
    optional_warning: bool = False
    live_base_reg: str | None = None
    live_base_offset: int = 0
    live_base_stack_disp: int | None = None

    def __post_init__(self) -> None:
        if self.instr_addr is None:
            self.instr_addr = self.address
        if not self.access_expr:
            self.access_expr = self.operand.text
        if not self.offset_expr:
            self.offset_expr = str(self.operand.disp)
        if self.static_offset is None and self.operand.index is None:
            self.static_offset = self.operand.disp
        if not self.is_read:
            self.is_read = self.access_kind in {"read", "readwrite", "unknown"}
        if not self.is_write:
            self.is_write = self.access_kind in {"write", "readwrite"}

    @property
    def base(self) -> str | None:
        return self.operand.base

    @property
    def index(self) -> str | None:
        return self.operand.index

    @property
    def disp(self) -> int:
        return self.operand.disp

    @property
    def fixed_offset(self) -> bool:
        return self.operand.fixed_offset

    @property
    def is_ip_relative(self) -> bool:
        return self.operand.is_ip_relative


@dataclass
class Field:
    field_id: str
    object_id: str
    offset: int
    size: int
    confidence: float
    access_count: int
    access_sizes: list[int]
    evidence_addresses: list[int]

    @property
    def end(self) -> int:
        return self.offset + self.size


@dataclass
class ObjectLayout:
    object_id: str
    kind: str
    base_register: str
    size: int
    min_disp: int
    max_disp: int
    base_disp_bias: int
    confidence: float
    access_count: int
    evidence_addresses: list[int]
    fields: list[Field] = field(default_factory=list)

    @property
    def end(self) -> int:
        return self.size


@dataclass
class CheckPlanEntry:
    address: int
    instruction: str
    operand: str
    access_kind: str
    access_size: int
    object_id: str
    field_id: str
    object_size: int
    field_offset: int
    field_size: int
    access_offset: int
    confidence: float
    violation_static: bool
    reason: str
    assembly_sketch: list[str]


def dataclass_to_dict(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, set):
        return sorted(dataclass_to_dict(item) for item in value)
    if isinstance(value, list):
        return [dataclass_to_dict(item) for item in value]
    if isinstance(value, dict):
        return {key: dataclass_to_dict(item) for key, item in value.items()}
    if hasattr(value, "__dataclass_fields__"):
        return {
            key: dataclass_to_dict(getattr(value, key))
            for key in value.__dataclass_fields__
        }
    return value
