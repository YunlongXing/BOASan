import json

from boasan.access_analysis import recover_memory_accesses, write_accesses_json
from boasan.ir import BinaryInfo, FieldCandidate, Function, Instruction, ObjectCandidate, Operand, SectionInfo


def _image():
    return BinaryInfo(
        path="synthetic",
        arch="x64",
        entry=0x1000,
        text_base=0x1000,
        text_bytes=b"\x90" * 0x100,
        sections=[SectionInfo(".text", 0x1000, 0, 0x100, 0x6, "SHT_PROGBITS", b"\x90" * 0x100)],
        imported_functions={"memset"},
    )


def _object():
    return ObjectCandidate("heap:1000", "heap", "rdi", 0x100, "fn", 0x1000, 0.9, [])


def _function(instructions):
    for instruction in instructions:
        instruction.function = "fn"
    return Function(0x1000, instructions[-1].address + instructions[-1].size, instructions, name="fn")


def test_fixed_offset_scalar_access_is_recorded_without_check():
    obj = _object()
    fields = [FieldCandidate(obj.id, 0x10, 4, "scalar", 0.9, ["scalar field"])]
    instructions = [
        Instruction(
            0x1010,
            3,
            "mov",
            "eax, [rdi + 0x10]",
            operands=[
                Operand("reg", "eax", reg="eax"),
                Operand("mem", "[rdi+0x10]", size=4, access="read", mem_base="rdi", mem_disp=0x10),
            ],
        )
    ]

    accesses = recover_memory_accesses(_image(), [obj], fields, instructions, [_function(instructions)])

    assert len(accesses) == 1
    access = accesses[0]
    assert access.field_id == "heap:1000:field_10"
    assert access.static_offset == 0x10
    assert access.is_read
    assert not access.needs_check
    assert not access.may_cross_field


def test_indexed_array_read_gets_fatal_check():
    obj = _object()
    fields = [FieldCandidate(obj.id, 0x20, 0x40, "array", 0.9, ["array field"], True)]
    instructions = [
        Instruction(
            0x1020,
            4,
            "mov",
            "eax, [rdi + rcx*4 + 0x20]",
            operands=[
                Operand("reg", "eax", reg="eax"),
                Operand(
                    "mem",
                    "[rdi+rcx*4+0x20]",
                    size=4,
                    access="read",
                    mem_base="rdi",
                    mem_index="rcx",
                    mem_scale=4,
                    mem_disp=0x20,
                ),
            ],
        )
    ]

    access = recover_memory_accesses(_image(), [obj], fields, instructions, [_function(instructions)])[0]

    assert access.needs_check
    assert access.fatal_check
    assert not access.optional_warning
    assert access.may_cross_field
    assert access.offset_expr == "0x20+rcx*4"


def test_oversized_fixed_read_gets_nonfatal_warning():
    obj = _object()
    fields = [FieldCandidate(obj.id, 0x30, 4, "scalar", 0.95, ["scalar field"])]
    instructions = [
        Instruction(
            0x1030,
            4,
            "mov",
            "rax, [rdi + 0x30]",
            operands=[
                Operand("reg", "rax", reg="rax"),
                Operand("mem", "[rdi+0x30]", size=8, access="read", mem_base="rdi", mem_disp=0x30),
            ],
        )
    ]

    access = recover_memory_accesses(_image(), [obj], fields, instructions, [_function(instructions)])[0]

    assert access.needs_check
    assert not access.fatal_check
    assert access.optional_warning
    assert "exceeds" in access.reason


def test_bulk_low_confidence_field_is_optional_warning(tmp_path):
    obj = _object()
    fields = [FieldCandidate(obj.id, 0x40, 0x20, "array", 0.7, ["low confidence array"])]
    instructions = [
        Instruction(
            0x1040,
            4,
            "lea",
            "rdi, [rdi + 0x40]",
            operands=[
                Operand("reg", "rdi", reg="rdi"),
                Operand("mem", "[rdi+0x40]", mem_base="rdi", mem_disp=0x40),
            ],
        ),
        Instruction(
            0x1044,
            5,
            "mov",
            "edx, 0x30",
            operands=[Operand("reg", "edx", reg="edx"), Operand("imm", "0x30", imm=0x30)],
        ),
        Instruction(0x1049, 5, "call", "memset"),
    ]

    accesses = recover_memory_accesses(_image(), [obj], fields, instructions, [_function(instructions)])
    bulk = [access for access in accesses if access.address == 0x1049][0]

    assert bulk.needs_check
    assert bulk.optional_warning
    assert not bulk.fatal_check
    assert bulk.access_size == 0x30
    assert bulk.is_write

    output = tmp_path / "out" / "accesses.json"
    write_accesses_json(_image(), [obj], fields, accesses, output)
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["access_count"] == len(accesses)
    assert data["optional_warning_count"] == 1
