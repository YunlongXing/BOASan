import json

from boasan.ir import BinaryInfo, Function, Instruction, ObjectCandidate, Operand, SectionInfo, SymbolInfo
from boasan.object_recovery import recover_object_candidates, write_objects_json


def _image():
    return BinaryInfo(
        path="synthetic",
        arch="x64",
        entry=0x1000,
        text_base=0x1000,
        text_bytes=b"\x90" * 0x80,
        sections=[
            SectionInfo(".text", 0x1000, 0, 0x80, 0x6, "SHT_PROGBITS", b"\x90" * 0x80),
            SectionInfo(".rodata", 0x2000, 0x100, 0x100, 0x2, "SHT_PROGBITS", b"A" * 0x100),
            SectionInfo(".bss", 0x3000, 0x200, 0x80, 0x3, "SHT_NOBITS", b""),
        ],
        symbols=[
            SymbolInfo("g_table", 0x2020, 16, "STT_OBJECT", "STB_GLOBAL", ".rodata"),
            SymbolInfo("malloc", 0, 0, "STT_FUNC", "STB_GLOBAL", None, is_import=True),
            SymbolInfo("memset", 0, 0, "STT_FUNC", "STB_GLOBAL", None, is_import=True),
        ],
        imported_functions={"malloc", "memset"},
    )


def _function(instructions):
    return Function(
        start=instructions[0].address,
        end=instructions[-1].address + instructions[-1].size,
        instructions=instructions,
        name="fn",
    )


def test_recover_heap_object_from_malloc_constant_size_and_return_save():
    image = _image()
    instructions = [
        Instruction(
            0x1010,
            5,
            "mov",
            "edi, 0x40",
            operands=[Operand("reg", "edi", reg="edi"), Operand("imm", "0x40", imm=0x40)],
        ),
        Instruction(0x1015, 5, "call", "malloc"),
        Instruction(
            0x101a,
            3,
            "mov",
            "rbx, rax",
            operands=[Operand("reg", "rbx", reg="rbx"), Operand("reg", "rax", reg="rax")],
        ),
    ]

    objects = recover_object_candidates(image, instructions, [_function(instructions)])
    heap = [obj for obj in objects if obj.kind == "heap"][0]

    assert heap.base_expr == "rbx"
    assert heap.size == 0x40
    assert heap.allocation_site == 0x1015
    assert heap.confidence >= 0.8


def test_recover_heap_argument_stops_at_known_heap_base_register():
    image = _image()
    instructions = [
        Instruction(
            0x1010,
            5,
            "mov",
            "edi, 0x40",
            operands=[Operand("reg", "edi", reg="edi"), Operand("imm", "0x40", imm=0x40)],
        ),
        Instruction(0x1015, 5, "call", "malloc"),
        Instruction(
            0x101a,
            3,
            "mov",
            "rbx, rax",
            operands=[Operand("reg", "rbx", reg="rbx"), Operand("reg", "rax", reg="rax")],
        ),
        Instruction(
            0x1020,
            3,
            "mov",
            "rdi, rbx",
            operands=[Operand("reg", "rdi", reg="rdi"), Operand("reg", "rbx", reg="rbx")],
        ),
        Instruction(0x1023, 5, "call", "0x1100", operands=[Operand("imm", "0x1100", imm=0x1100)]),
        Instruction(0x1028, 1, "ret", ""),
        Instruction(
            0x1100,
            3,
            "mov",
            "qword ptr [rsp - 0x8], rdi",
            operands=[
                Operand("mem", "[rsp-0x8]", mem_base="rsp", mem_disp=-8),
                Operand("reg", "rdi", reg="rdi"),
            ],
        ),
        Instruction(0x1103, 1, "ret", ""),
    ]
    functions = [
        Function(0x1010, 0x1029, instructions[:6], name="caller"),
        Function(0x1100, 0x1104, instructions[6:], name="callee"),
    ]

    objects = recover_object_candidates(image, instructions, functions)
    heap_args = [obj for obj in objects if obj.id.startswith("heaparg:callee")]

    assert heap_args
    assert heap_args[0].size == 0x40
    assert heap_args[0].base_expr == "[rsp-0x8]"


def test_recover_stack_object_from_memset_destination_and_size():
    image = _image()
    instructions = [
        Instruction(
            0x1020,
            4,
            "lea",
            "rdi, [rbp - 0x40]",
            operands=[
                Operand("reg", "rdi", reg="rdi"),
                Operand("mem", "[rbp-0x40]", mem_base="rbp", mem_disp=-0x40),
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

    objects = recover_object_candidates(image, instructions, [_function(instructions)])
    stack = [obj for obj in objects if obj.kind == "stack" and obj.base_expr == "[rbp-0x40]"][0]

    assert stack.size == 0x40
    assert stack.function == "fn"
    assert any("memset" in item for item in stack.evidence)


def test_recover_global_object_from_rip_relative_symbol(tmp_path):
    image = _image()
    target = 0x2024
    instructions = [
        Instruction(
            0x1030,
            7,
            "mov",
            "eax, dword ptr [rip + disp]",
            operands=[
                Operand(
                    "mem",
                    "[rip+0x101d]",
                    size=4,
                    access="read",
                    mem_base="rip",
                    mem_disp=target - (0x1030 + 7),
                )
            ],
            function="fn",
        )
    ]

    objects = recover_object_candidates(image, instructions, [_function(instructions)])
    global_obj = [obj for obj in objects if obj.kind == "global"][0]

    assert global_obj.base_expr == "g_table"
    assert global_obj.size == 16
    assert global_obj.allocation_site == 0x2020

    output = tmp_path / "out" / "objects.json"
    write_objects_json(image, objects, output)
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["object_count"] == len(objects)
    assert data["objects"][0]["kind"] in {"global", "heap", "stack"}
