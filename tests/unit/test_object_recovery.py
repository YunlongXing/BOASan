import json

from boasan.ir import BinaryInfo, Function, Instruction, ObjectCandidate, Operand, SectionInfo, SymbolInfo
from boasan.object_recovery import recover_heap_argument_objects, recover_object_candidates, write_objects_json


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


def test_recover_heap_argument_preserves_subobject_pointer_offset():
    image = _image()
    heap = ObjectCandidate("heap:0x900", "heap", "rbx", 64, "caller", 0x900, .9, [])
    reg = lambda name: Operand("reg", name, reg=name, size=8)
    caller = [
        Instruction(0x1000, 3, "mov", "rsi, rbx", operands=[reg("rsi"), reg("rbx")]),
        Instruction(0x1003, 3, "add", "rsi, 16", operands=[reg("rsi"), Operand("imm", "16", imm=16)]),
        Instruction(0x1006, 3, "mov", "rdx, rbx", operands=[reg("rdx"), reg("rbx")]),
        Instruction(0x1009, 3, "add", "rdx, 32", operands=[reg("rdx"), Operand("imm", "32", imm=32)]),
        Instruction(0x100c, 5, "call", "0x1100", operands=[Operand("imm", "0x1100", imm=0x1100)]),
        Instruction(0x1011, 1, "ret", ""),
    ]
    callee = [
        Instruction(0x1100, 3, "mov", "rdi, rsi", operands=[reg("rdi"), reg("rsi")]),
        Instruction(0x1103, 5, "call", "0x1200", operands=[Operand("imm", "0x1200", imm=0x1200)]),
        Instruction(0x1108, 1, "ret", ""),
    ]
    inner = [Instruction(0x1200, 1, "ret", "")]
    functions = [Function(0x1000, 0x1012, caller, name="caller"),
                 Function(0x1100, 0x1109, callee, name="callee"),
                 Function(0x1200, 0x1201, inner, name="inner")]
    objects = recover_heap_argument_objects(image, caller + callee + inner, [heap], functions)
    first = next(obj for obj in objects if obj.id.startswith("heaparg:callee:rsi:"))
    assert (first.source_object_id, first.source_offset, first.size, first.subobject_bound_hint) == (
        heap.id, 16, 48, 16,
    )
    forwarded = next(obj for obj in objects if obj.id.startswith("heaparg:inner:rdi:"))
    assert (forwarded.source_object_id, forwarded.source_offset, forwarded.size,
            forwarded.subobject_bound_hint) == (heap.id, 16, 48, 16)


def test_recover_heap_argument_through_nested_direct_calls():
    image = _image()
    reg = lambda name: Operand("reg", name, size=8, reg=name)
    call = lambda address, target: Instruction(
        address, 5, "call", f"0x{target:x}", operands=[Operand("imm", f"0x{target:x}", imm=target)]
    )
    groups = [
        [
            Instruction(0x1000, 5, "mov", "edi, 0x40", operands=[reg("edi"), Operand("imm", "0x40", imm=0x40)]),
            Instruction(0x1005, 5, "call", "malloc"),
            Instruction(0x100a, 3, "mov", "rbx, rax", operands=[reg("rbx"), reg("rax")]),
            Instruction(0x100d, 3, "mov", "rdi, rbx", operands=[reg("rdi"), reg("rbx")]),
            call(0x1010, 0x1100),
            Instruction(0x1015, 1, "ret", ""),
        ],
        [
            Instruction(0x1100, 3, "mov", "rbx, rdi", operands=[reg("rbx"), reg("rdi")]),
            Instruction(0x1103, 3, "mov", "rdi, rbx", operands=[reg("rdi"), reg("rbx")]),
            call(0x1106, 0x1200),
            Instruction(0x110b, 1, "ret", ""),
        ],
        [
            Instruction(0x1200, 3, "mov", "rbx, rdi", operands=[reg("rbx"), reg("rdi")]),
            Instruction(0x1203, 3, "mov", "rdi, rbx", operands=[reg("rdi"), reg("rbx")]),
            call(0x1206, 0x1300),
            Instruction(0x120b, 1, "ret", ""),
        ],
        [Instruction(0x1300, 1, "ret", "")],
    ]
    names = ("caller", "ctor", "base_ctor", "worker")
    functions = [Function(group[0].address, group[-1].address + group[-1].size, group, name=name)
                 for name, group in zip(names, groups)]
    objects = recover_object_candidates(image, [ins for group in groups for ins in group], functions)

    assert {obj.function for obj in objects if obj.id.startswith("heaparg:")} == {
        "ctor", "base_ctor", "worker"
    }
    assert all(obj.size == 0x40 for obj in objects if obj.id.startswith("heaparg:"))


def test_recover_heap_argument_through_tail_call_chain():
    image = _image()
    reg = lambda name: Operand("reg", name, size=8, reg=name)
    caller = [
        Instruction(0x1000, 5, "mov", "edi, 0x28", operands=[reg("edi"), Operand("imm", "0x28", imm=0x28)]),
        Instruction(0x1005, 5, "call", "malloc"),
        Instruction(0x100a, 3, "mov", "rdi, rax", operands=[reg("rdi"), reg("rax")]),
        Instruction(0x100d, 5, "call", "0x1100", operands=[Operand("imm", "0x1100", imm=0x1100)]),
        Instruction(0x1012, 1, "ret", ""),
    ]
    relay = [Instruction(0x1100, 2, "jmp", "0x1200", operands=[Operand("imm", "0x1200", imm=0x1200)])]
    sink = [Instruction(0x1200, 1, "ret", "")]
    functions = [Function(0x1000, 0x1013, caller, name="caller"),
                 Function(0x1100, 0x1102, relay, name="relay"),
                 Function(0x1200, 0x1201, sink, name="sink")]

    objects = recover_object_candidates(image, caller + relay + sink, functions)

    assert {obj.function for obj in objects if obj.id.startswith("heaparg:")} == {"relay", "sink"}
    assert all(obj.size == 0x28 for obj in objects if obj.id.startswith("heaparg:"))


def _returning_wrapper(null_return=0):
    reg = lambda name: Operand("reg", name, reg=name, size=8)
    slot = Operand("mem", "[rbp-0x8]", mem_base="rbp", mem_disp=-8, size=8)
    wrapper = [
        Instruction(0x1000, 5, "mov", "edi, 0x40", operands=[reg("edi"), Operand("imm", "0x40", imm=0x40)]),
        Instruction(0x1005, 5, "call", "malloc"),
        Instruction(0x100a, 3, "mov", "[rbp-0x8], rax", operands=[slot, reg("rax")]),
        Instruction(0x100d, 3, "cmp", "[rbp-0x8], 0", operands=[slot, Operand("imm", "0", imm=0)]),
        Instruction(0x1010, 2, "je", "0x1020", operands=[Operand("imm", "0x1020", imm=0x1020)]),
        Instruction(0x1012, 3, "mov", "rax, [rbp-0x8]", operands=[reg("rax"), slot]),
        Instruction(0x1015, 5, "jmp", "0x1024", operands=[Operand("imm", "0x1024", imm=0x1024)]),
        Instruction(0x1020, 5, "mov", f"eax, {null_return}", operands=[reg("eax"), Operand("imm", str(null_return), imm=null_return)]),
        Instruction(0x1024, 1, "ret", ""),
    ]
    caller = [
        Instruction(0x1100, 5, "call", "0x1000", operands=[Operand("imm", "0x1000", imm=0x1000)]),
        Instruction(0x1105, 3, "mov", "rbx, rax", operands=[reg("rbx"), reg("rax")]),
        Instruction(0x1108, 3, "mov", "rdi, rbx", operands=[reg("rdi"), reg("rbx")]),
        Instruction(0x110b, 5, "call", "0x1200", operands=[Operand("imm", "0x1200", imm=0x1200)]),
        Instruction(0x1110, 1, "ret", ""),
    ]
    callee = [Instruction(0x1200, 1, "ret", "")]
    functions = [Function(0x1000, 0x1025, wrapper, name="wrapper"),
                 Function(0x1100, 0x1111, caller, name="caller"),
                 Function(0x1200, 0x1201, callee, name="callee")]
    return wrapper + caller + callee, functions


def test_recover_allocator_returning_wrapper_and_forwarded_argument():
    instructions, functions = _returning_wrapper()
    objects = recover_object_candidates(_image(), instructions, functions)
    returned = next(obj for obj in objects if obj.id == "heap:0x1100")
    assert returned.size == 0x40
    assert returned.source_object_id == "heap:0x1005"
    assert any(obj.id.startswith("heaparg:callee:rdi:0x1100") for obj in objects)


def test_reject_wrapper_with_unrelated_return_value():
    instructions, functions = _returning_wrapper(null_return=7)
    objects = recover_object_candidates(_image(), instructions, functions)
    assert not any(obj.id == "heap:0x1100" for obj in objects)


def test_recover_heap_argument_skips_ambiguous_callee_owners():
    image = _image()
    reg = lambda name: Operand("reg", name, size=8, reg=name)
    caller = []
    for start in (0x1000, 0x1020):
        caller.extend([
            Instruction(start, 5, "mov", "edi, 0x40", operands=[reg("edi"), Operand("imm", "0x40", imm=0x40)]),
            Instruction(start + 5, 5, "call", "malloc"),
            Instruction(start + 10, 3, "mov", "rbx, rax", operands=[reg("rbx"), reg("rax")]),
            Instruction(start + 13, 3, "mov", "rdi, rbx", operands=[reg("rdi"), reg("rbx")]),
            Instruction(start + 16, 5, "call", "0x1100", operands=[Operand("imm", "0x1100", imm=0x1100)]),
        ])
    caller.append(Instruction(0x1035, 1, "ret", ""))
    callee = [Instruction(0x1100, 1, "ret", "")]
    functions = [Function(0x1000, 0x1036, caller, name="caller"),
                 Function(0x1100, 0x1101, callee, name="callee")]
    objects = recover_object_candidates(image, caller + callee, functions)

    assert len([obj for obj in objects if obj.id.startswith("heap:")]) == 2
    assert not [obj for obj in objects if obj.id.startswith("heaparg:callee")]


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
