import json

from boasan.field_recovery import recover_field_candidates, write_fields_json
from boasan.ir import BinaryInfo, Function, Instruction, ObjectCandidate, Operand, SectionInfo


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


def _function(instructions):
    for instruction in instructions:
        instruction.function = "fn"
    return Function(0x1000, instructions[-1].address + instructions[-1].size, instructions, name="fn")


def _object():
    return ObjectCandidate(
        id="heap:1000",
        kind="heap",
        base_expr="rdi",
        size=0x80,
        function="fn",
        allocation_site=0x1000,
        confidence=0.9,
        evidence=["synthetic object"],
    )


def test_recover_scalar_fields_from_repeated_constant_offsets():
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
        ),
        Instruction(
            0x1014,
            3,
            "mov",
            "ecx, [rdi + 0x10]",
            operands=[
                Operand("reg", "ecx", reg="ecx"),
                Operand("mem", "[rdi+0x10]", size=4, access="read", mem_base="rdi", mem_disp=0x10),
            ],
        ),
        Instruction(
            0x1018,
            3,
            "mov",
            "[rdi + 0x18], rax",
            operands=[
                Operand("mem", "[rdi+0x18]", size=8, access="write", mem_base="rdi", mem_disp=0x18),
                Operand("reg", "rax", reg="rax"),
            ],
        ),
    ]

    fields = recover_field_candidates(_image(), [_object()], instructions, [_function(instructions)])

    first = [field for field in fields if field.offset == 0x10][0]
    assert first.kind == "scalar"
    assert first.size == 8
    assert first.confidence >= 0.8

    second = [field for field in fields if field.offset == 0x18][0]
    assert second.kind == "scalar"
    assert second.size == 0x80 - 0x18


def test_recover_checkable_array_from_memset_constant_length():
    image = _image()
    obj = ObjectCandidate("heap:1000", "heap", "rbx", 0x100, "fn", 0x1000, 0.9, [])
    instructions = [
        Instruction(
            0x1020,
            4,
            "lea",
            "rdi, [rbx + 0x20]",
            operands=[
                Operand("reg", "rdi", reg="rdi"),
                Operand("mem", "[rbx+0x20]", mem_base="rbx", mem_disp=0x20),
            ],
        ),
        Instruction(
            0x1024,
            5,
            "mov",
            "edx, 0x40",
            operands=[Operand("reg", "edx", reg="edx"), Operand("imm", "0x40", imm=0x40)],
        ),
        Instruction(0x1029, 5, "call", "memset"),
    ]

    fields = recover_field_candidates(image, [obj], instructions, [_function(instructions)])
    array = fields[0]

    assert array.offset == 0x20
    assert array.size == 0x40
    assert array.kind == "array"
    assert array.confidence >= 0.8
    assert array.allow_intra_object_check


def test_recover_checkable_zero_offset_array_from_string_api_and_next_field():
    image = _image()
    obj = ObjectCandidate("heap:1000", "heap", "rax", 20, "fn", 0x1000, 0.9, [])
    instructions = [
        Instruction(
            0x1020,
            7,
            "mov",
            "dword ptr [rax + 0x10], 1",
            operands=[
                Operand("mem", "[rax+0x10]", size=4, access="write", mem_base="rax", mem_disp=0x10),
                Operand("imm", "1", imm=1),
            ],
        ),
        Instruction(
            0x1027,
            3,
            "mov",
            "rdi, rax",
            operands=[Operand("reg", "rdi", reg="rdi"), Operand("reg", "rax", reg="rax")],
        ),
        Instruction(0x102a, 5, "call", "strcpy"),
    ]

    fields = recover_field_candidates(image, [obj], instructions, [_function(instructions)])

    array = [field for field in fields if field.offset == 0][0]
    assert array.kind == "array"
    assert array.size == 0x10
    assert array.confidence >= 0.8
    assert array.allow_intra_object_check


def test_recover_string_field_when_object_base_is_moved_to_argument_register():
    image = _image()
    obj = ObjectCandidate("heap:1000", "heap", "rbx", 72, "fn", 0x1000, 0.9, [])
    instructions = [
        Instruction(
            0x1020,
            7,
            "mov",
            "dword ptr [rbx + 0x40], 1",
            operands=[
                Operand("mem", "[rbx+0x40]", size=4, access="write", mem_base="rbx", mem_disp=0x40),
                Operand("imm", "1", imm=1),
            ],
        ),
        Instruction(
            0x1027,
            3,
            "mov",
            "rdi, rbx",
            operands=[Operand("reg", "rdi", reg="rdi"), Operand("reg", "rbx", reg="rbx")],
        ),
        Instruction(0x102a, 5, "call", "strcpy"),
    ]

    fields = recover_field_candidates(image, [obj], instructions, [_function(instructions)])
    array = [field for field in fields if field.offset == 0][0]

    assert array.kind == "array"
    assert array.size == 0x40
    assert array.confidence >= 0.8


def test_recover_array_from_indexed_access_and_pointer_from_later_address_use(tmp_path):
    image = _image()
    obj = _object()
    instructions = [
        Instruction(
            0x1030,
            4,
            "mov",
            "eax, [rdi + rcx*4 + 0x30]",
            operands=[
                Operand("reg", "eax", reg="eax"),
                Operand(
                    "mem",
                    "[rdi+rcx*4+0x30]",
                    size=4,
                    access="read",
                    mem_base="rdi",
                    mem_index="rcx",
                    mem_scale=4,
                    mem_disp=0x30,
                ),
            ],
        ),
        Instruction(
            0x1038,
            4,
            "mov",
            "rax, [rdi + 0x08]",
            operands=[
                Operand("reg", "rax", reg="rax"),
                Operand("mem", "[rdi+0x8]", size=8, access="read", mem_base="rdi", mem_disp=0x08),
            ],
        ),
        Instruction(
            0x103c,
            3,
            "mov",
            "ecx, [rax + 0x4]",
            operands=[
                Operand("reg", "ecx", reg="ecx"),
                Operand("mem", "[rax+0x4]", size=4, access="read", mem_base="rax", mem_disp=0x04),
            ],
        ),
    ]

    fields = recover_field_candidates(image, [obj], instructions, [_function(instructions)])

    pointer = [field for field in fields if field.offset == 0x08][0]
    assert pointer.kind == "pointer"

    array = [field for field in fields if field.offset == 0x30][0]
    assert array.kind == "array"
    assert array.confidence >= 0.8

    output = tmp_path / "out" / "fields.json"
    write_fields_json(image, [obj], fields, output)
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["field_count"] == len(fields)
    assert data["checkable_array_field_count"] >= 1


def test_heaparg_array_size_uses_sibling_allocation_site_boundary():
    image = _image()
    caller_obj = ObjectCandidate("heap:1000", "heap", "rbx", 144, "caller", 0x1000, 0.9, [])
    callee_obj = ObjectCandidate("heaparg:callee:rdi:1000", "heap", "rdi", 144, "callee", 0x1000, 0.88, [])
    caller_instructions = [
        Instruction(
            0x1010,
            4,
            "mov",
            "qword ptr [rbx + 0x80], rax",
            operands=[
                Operand("mem", "[rbx+0x80]", size=8, access="write", mem_base="rbx", mem_disp=0x80),
                Operand("reg", "rax", reg="rax"),
            ],
            function="caller",
        ),
        Instruction(
            0x1018,
            4,
            "mov",
            "qword ptr [rbx + 0x88], rax",
            operands=[
                Operand("mem", "[rbx+0x88]", size=8, access="write", mem_base="rbx", mem_disp=0x88),
                Operand("reg", "rax", reg="rax"),
            ],
            function="caller",
        ),
    ]
    callee_instructions = [
        Instruction(
            0x1100,
            4,
            "mov",
            "rsi, qword ptr [rdi + rax*8]",
            operands=[
                Operand("reg", "rsi", reg="rsi"),
                Operand("mem", "[rdi+rax*8]", size=8, access="read", mem_base="rdi", mem_index="rax", mem_scale=8),
            ],
            function="callee",
        )
    ]
    functions = [
        Function(0x1010, 0x101c, caller_instructions, name="caller"),
        Function(0x1100, 0x1104, callee_instructions, name="callee"),
    ]

    fields = recover_field_candidates(
        image,
        [caller_obj, callee_obj],
        caller_instructions + callee_instructions,
        functions,
    )
    array = [field for field in fields if field.object_id == callee_obj.id and field.offset == 0][0]

    assert array.kind == "array"
    assert array.size == 0x80
    assert array.allow_intra_object_check
