import json

from boasan.disasm import Disassembler, recover_functions, write_disasm_json
from boasan.ir import BinaryInfo, Instruction, Operand, SectionInfo, SymbolInfo


def _binary():
    return BinaryInfo(
        path="synthetic",
        arch="x64",
        entry=0x1000,
        text_base=0x1000,
        text_bytes=b"\x90" * 0x30,
        sections=[
            SectionInfo(
                name=".text",
                address=0x1000,
                offset=0,
                size=0x30,
                flags=0x6,
                section_type="SHT_PROGBITS",
                data=b"\x90" * 0x30,
            )
        ],
    )


def test_instruction_phase2_memory_summary_fields():
    instruction = Instruction(
        address=0x1014,
        size=4,
        mnemonic="mov",
        op_str="dword ptr [rdi + rax*4 + 8], ecx",
        operands=[
            Operand(
                kind="mem",
                text="[rdi+rax*4+0x8]",
                size=4,
                access="write",
                mem_base="rdi",
                mem_index="rax",
                mem_scale=4,
                mem_disp=8,
            )
        ],
    )

    assert instruction.writes_memory
    assert not instruction.reads_memory
    assert instruction.mem_base == "rdi"
    assert instruction.mem_index == "rax"
    assert instruction.mem_scale == 4
    assert instruction.mem_disp == 8
    assert instruction.access_size == 4
    assert instruction.memory_operands[0].text == "[rdi+rax*4+0x8]"


def test_vector_move_store_and_load_have_distinct_memory_direction():
    section = SectionInfo(
        name=".text", address=0x1000, offset=0, size=8, flags=0x6,
        section_type="SHT_PROGBITS", data=bytes.fromhex("0f1140180f104018"),
    )
    store, load = Disassembler().disassemble_section(section)
    assert store.mnemonic == "movups" and store.writes_memory and not store.reads_memory
    assert store.operands[0].access == "write"
    assert load.mnemonic == "movups" and load.reads_memory and not load.writes_memory
    assert load.operands[1].access == "read"


def test_recover_functions_from_entry_call_target_prologue_and_ret(tmp_path):
    image = _binary()
    instructions = [
        Instruction(0x1000, 1, "push", "rbp"),
        Instruction(0x1001, 3, "mov", "rbp, rsp"),
        Instruction(0x1004, 5, "call", "0x1010", operands=[Operand(kind="imm", text="0x1010", imm=0x1010)]),
        Instruction(0x1009, 1, "ret", ""),
        Instruction(0x1010, 1, "push", "rbp"),
        Instruction(0x1011, 3, "mov", "rbp, rsp"),
        Instruction(0x1014, 4, "mov", "dword ptr [rdi + rax*4 + 8], ecx"),
        Instruction(0x1018, 1, "ret", ""),
    ]

    functions = recover_functions(image, instructions)

    assert [(fn.start, fn.end, fn.name) for fn in functions] == [
        (0x1000, 0x100a, "sub_1000"),
        (0x1010, 0x1019, "sub_1010"),
    ]
    assert all(fn.cfg.number_of_nodes() == len(fn.instructions) for fn in functions)
    assert instructions[0].function == "sub_1000"
    assert instructions[-1].function == "sub_1010"

    output = tmp_path / "out" / "disasm.json"
    write_disasm_json(image, instructions, functions, output)
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["binary"]["text_base"] == 0x1000
    assert len(data["functions"]) == 2
    assert data["functions"][0]["cfg"]["edges"]


def test_recover_functions_unions_symbols_and_heuristics():
    image = _binary()
    image.symbols = [
        SymbolInfo(
            name="main",
            address=0x1000,
            size=0x0a,
            kind="STT_FUNC",
            bind="STB_GLOBAL",
            section=".text",
        )
    ]
    instructions = [
        Instruction(0x1000, 1, "push", "rbp"),
        Instruction(0x1001, 3, "mov", "rbp, rsp"),
        Instruction(0x1004, 5, "call", "0x1010", operands=[Operand(kind="imm", text="0x1010", imm=0x1010)]),
        Instruction(0x1009, 1, "ret", ""),
        Instruction(0x1010, 1, "push", "rbp"),
        Instruction(0x1011, 3, "mov", "rbp, rsp"),
        Instruction(0x1014, 4, "mov", "eax, dword ptr [rdi]"),
        Instruction(0x1018, 1, "ret", ""),
    ]

    functions = recover_functions(image, instructions)

    assert [(fn.start, fn.name) for fn in functions] == [
        (0x1000, "main"),
        (0x1010, "sub_1010"),
    ]
    assert {fn.source for fn in functions} == {"symbol+heuristic"}
