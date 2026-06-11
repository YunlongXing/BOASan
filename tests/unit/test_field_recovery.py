from boasan.access_analysis import analyze_accesses
from boasan.field_recovery import recover_field_candidates, recover_fields
from boasan.instrumentation import build_instrumentation_plan
from boasan.ir import BinaryInfo, Function, Instruction, MemoryOperand, ObjectCandidate, Operand, SectionInfo
from boasan.object_recovery import recover_objects


def _insn(address, mnemonic, operand):
    return Instruction(
        address=address,
        size=7,
        mnemonic=mnemonic,
        op_str=operand.text,
        bytes_hex="",
        section=".text",
        memory_operands=[operand],
    )


def _mem(base, disp, size, access):
    sign = "+" if disp >= 0 else "-"
    return MemoryOperand(
        base=base,
        index=None,
        scale=1,
        disp=disp,
        size=size,
        access=access,
        text=f"[{base}{sign}0x{abs(disp):x}]",
    )


def _mock_image():
    return BinaryInfo(
        path="mock",
        arch="x64",
        entry=0x1000,
        text_base=0x1000,
        text_bytes=b"\x90" * 0x80,
        sections=[SectionInfo(".text", 0x1000, 0, 0x80, 0x6, "SHT_PROGBITS", b"\x90" * 0x80)],
    )


def _mock_function(instructions):
    for instruction in instructions:
        instruction.function = "fn"
    return Function(0x1000, instructions[-1].address + instructions[-1].size, instructions, name="fn")


def test_phase11_field_recovery_from_indexed_and_scalar_mock_accesses():
    obj = ObjectCandidate(
        id="heap:mock",
        kind="heap",
        base_expr="rdi",
        size=20,
        function="fn",
        allocation_site=0x1000,
        confidence=0.9,
        evidence=["mock object"],
    )
    instructions = [
        Instruction(
            0x1010,
            4,
            "mov",
            "byte ptr [rdi + rcx], al",
            operands=[
                Operand(
                    "mem",
                    "[rdi+rcx]",
                    size=1,
                    access="write",
                    mem_base="rdi",
                    mem_index="rcx",
                    mem_scale=1,
                    mem_disp=0,
                ),
                Operand("reg", "al", reg="al"),
            ],
        ),
        Instruction(
            0x1020,
            4,
            "mov",
            "eax, [rdi + 0x10]",
            operands=[
                Operand("reg", "eax", reg="eax"),
                Operand("mem", "[rdi+0x10]", size=4, access="read", mem_base="rdi", mem_disp=0x10),
            ],
        ),
    ]

    fields = recover_field_candidates(_mock_image(), [obj], instructions, [_mock_function(instructions)])

    assert [(field.offset, field.size, field.kind) for field in fields] == [
        (0, 16, "array"),
        (16, 4, "scalar"),
    ]


def test_field_recovery_marks_alias_loaded_field_pointer():
    obj = ObjectCandidate(
        id="heap:mock",
        kind="heap",
        base_expr="[rbp-0x8]",
        size=32,
        function="fn",
        allocation_site=0x1000,
        confidence=0.9,
        evidence=["mock object"],
    )
    instructions = [
        Instruction(
            0x1030,
            4,
            "mov",
            "rbx, qword ptr [rbp - 0x8]",
            operands=[
                Operand("reg", "rbx", reg="rbx"),
                Operand("mem", "[rbp-0x8]", size=8, access="read", mem_base="rbp", mem_disp=-0x8),
            ],
        ),
        Instruction(
            0x1034,
            4,
            "mov",
            "rax, qword ptr [rbx + 0x10]",
            operands=[
                Operand("reg", "rax", reg="rax"),
                Operand("mem", "[rbx+0x10]", size=8, access="read", mem_base="rbx", mem_disp=0x10),
            ],
        ),
        Instruction(
            0x1038,
            4,
            "mov",
            "ecx, dword ptr [rax]",
            operands=[
                Operand("reg", "ecx", reg="ecx"),
                Operand("mem", "[rax]", size=4, access="read", mem_base="rax", mem_disp=0),
            ],
        ),
    ]

    fields = recover_field_candidates(_mock_image(), [obj], instructions, [_mock_function(instructions)])

    pointer_fields = [field for field in fields if field.offset == 0x10]
    assert pointer_fields
    assert pointer_fields[0].kind == "pointer"
    assert pointer_fields[0].confidence >= 0.8


def test_recover_fields_and_flag_cross_field_store():
    instructions = [
        _insn(0x401000, "mov", _mem("rdi", 0, 4, "write")),
        _insn(0x401010, "mov", _mem("rdi", 4, 4, "write")),
        _insn(0x401020, "mov", _mem("rdi", 0, 8, "write")),
    ]

    accesses = analyze_accesses(instructions)
    objects = recover_objects(accesses)
    recover_fields(objects, accesses)
    plan = build_instrumentation_plan(objects, accesses, min_confidence=0.55)

    assert len(objects) == 1
    assert [(field.offset, field.size) for field in objects[0].fields] == [(0, 4), (4, 4)]
    assert any(entry.violation_static for entry in plan)
    violating = [entry for entry in plan if entry.violation_static][0]
    assert violating.access_size == 8
    assert violating.field_offset == 0
    assert violating.field_size == 4


def test_no_cross_field_store_has_no_static_violation():
    instructions = [
        _insn(0x401000, "mov", _mem("rdi", 0, 4, "write")),
        _insn(0x401010, "mov", _mem("rdi", 4, 4, "write")),
    ]

    accesses = analyze_accesses(instructions)
    objects = recover_objects(accesses)
    recover_fields(objects, accesses)
    plan = build_instrumentation_plan(objects, accesses, min_confidence=0.55)

    assert len(plan) == 2
    assert not any(entry.violation_static for entry in plan)
