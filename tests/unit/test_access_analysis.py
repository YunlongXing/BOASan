from boasan.access_analysis import analyze_accesses, is_field_sensitive_candidate, recover_memory_accesses
from boasan.ir import BinaryInfo, FieldCandidate, Function, Instruction, MemoryOperand, ObjectCandidate, Operand, SectionInfo


def _image():
    return BinaryInfo(
        path="mock",
        arch="x64",
        entry=0x1000,
        text_base=0x1000,
        text_bytes=b"\x90" * 0x100,
        sections=[SectionInfo(".text", 0x1000, 0, 0x100, 0x6, "SHT_PROGBITS", b"\x90" * 0x100)],
        imported_functions={"memcpy"},
    )


def _object():
    return ObjectCandidate("heap:mock", "heap", "rdi", 64, "fn", 0x1000, 0.9, ["mock object"])


def _function(instructions):
    for instruction in instructions:
        instruction.function = "fn"
    return Function(0x1000, instructions[-1].address + instructions[-1].size, instructions, name="fn")


def test_fixed_offset_register_operand_is_candidate():
    insn = Instruction(
        address=0x401000,
        size=7,
        mnemonic="mov",
        op_str="dword ptr [rdi+4], eax",
        bytes_hex="",
        section=".text",
        memory_operands=[
            MemoryOperand(
                base="rdi",
                index=None,
                scale=1,
                disp=4,
                size=4,
                access="write",
                text="[rdi+0x4]",
            )
        ],
    )

    access = analyze_accesses([insn])[0]

    assert is_field_sensitive_candidate(access)
    assert access.access_kind == "write"
    assert access.confidence >= 0.4


def test_rip_relative_operand_is_not_candidate():
    insn = Instruction(
        address=0x401010,
        size=7,
        mnemonic="mov",
        op_str="rax, qword ptr [rip+0x200]",
        bytes_hex="",
        section=".text",
        memory_operands=[
            MemoryOperand(
                base="rip",
                index=None,
                scale=1,
                disp=0x200,
                size=8,
                access="read",
                text="[rip+0x200]",
            )
        ],
    )

    access = analyze_accesses([insn])[0]

    assert not is_field_sensitive_candidate(access)
    assert access.confidence < 0.2


def test_phase11_indexed_access_into_array_field_requires_check():
    obj = _object()
    fields = [FieldCandidate(obj.id, 0, 16, "array", 0.9, ["array"], True)]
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
        )
    ]

    access = recover_memory_accesses(_image(), [obj], fields, instructions, [_function(instructions)])[0]

    assert access.needs_check
    assert access.fatal_check
    assert access.may_cross_field


def test_indexed_access_wider_than_recovered_field_is_optional():
    obj = _object()
    fields = [FieldCandidate(obj.id, 0, 1, "array", 0.99, ["over-split array"], True)]
    instructions = [
        Instruction(
            0x1010,
            4,
            "mov",
            "qword ptr [rdi + rcx*8], rdx",
            operands=[
                Operand(
                    "mem",
                    "[rdi+rcx*8]",
                    size=8,
                    access="write",
                    mem_base="rdi",
                    mem_index="rcx",
                    mem_scale=8,
                    mem_disp=0,
                ),
                Operand("reg", "rdx", reg="rdx"),
            ],
        )
    ]

    access = recover_memory_accesses(_image(), [obj], fields, instructions, [_function(instructions)])[0]

    assert access.needs_check
    assert not access.fatal_check
    assert access.optional_warning


def test_phase11_fixed_scalar_access_does_not_require_check():
    obj = _object()
    fields = [FieldCandidate(obj.id, 0x10, 4, "scalar", 0.9, ["scalar"])]
    instructions = [
        Instruction(
            0x1020,
            4,
            "mov",
            "eax, [rdi + 0x10]",
            operands=[
                Operand("reg", "eax", reg="eax"),
                Operand("mem", "[rdi+0x10]", size=4, access="read", mem_base="rdi", mem_disp=0x10),
            ],
        )
    ]

    access = recover_memory_accesses(_image(), [obj], fields, instructions, [_function(instructions)])[0]

    assert not access.needs_check
    assert not access.may_cross_field


def test_phase11_memcpy_length_greater_than_field_size_requires_check():
    obj = ObjectCandidate("heap:mock", "heap", "rbx", 64, "fn", 0x1000, 0.9, ["mock object"])
    fields = [FieldCandidate(obj.id, 0x20, 16, "array", 0.9, ["array"], True)]
    instructions = [
        Instruction(
            0x1030,
            4,
            "lea",
            "rdi, [rbx + 0x20]",
            operands=[
                Operand("reg", "rdi", reg="rdi"),
                Operand("mem", "[rbx+0x20]", mem_base="rbx", mem_disp=0x20),
            ],
        ),
        Instruction(
            0x1034,
            5,
            "mov",
            "edx, 0x20",
            operands=[Operand("reg", "edx", reg="edx"), Operand("imm", "0x20", imm=0x20)],
        ),
        Instruction(0x1039, 5, "call", "memcpy"),
    ]

    accesses = recover_memory_accesses(_image(), [obj], fields, instructions, [_function(instructions)])
    memcpy_access = [access for access in accesses if access.address == 0x1039][0]

    assert memcpy_access.needs_check
    assert memcpy_access.fatal_check
    assert memcpy_access.access_size == 0x20


def test_bulk_access_uses_object_base_register_alias():
    obj = ObjectCandidate("heap:mock", "heap", "rbx", 64, "fn", 0x1000, 0.9, ["mock object"])
    fields = [FieldCandidate(obj.id, 0, 16, "array", 0.9, ["array"], True)]
    instructions = [
        Instruction(
            0x1030,
            3,
            "mov",
            "rdi, rbx",
            operands=[Operand("reg", "rdi", reg="rdi"), Operand("reg", "rbx", reg="rbx")],
        ),
        Instruction(
            0x1033,
            5,
            "mov",
            "edx, 0x20",
            operands=[Operand("reg", "edx", reg="edx"), Operand("imm", "0x20", imm=0x20)],
        ),
        Instruction(0x1038, 5, "call", "memcpy"),
    ]

    accesses = recover_memory_accesses(_image(), [obj], fields, instructions, [_function(instructions)])
    memcpy_access = [access for access in accesses if access.address == 0x1038][0]

    assert memcpy_access.needs_check
    assert memcpy_access.fatal_check
    assert memcpy_access.static_offset == 0


def test_safe_bulk_write_is_optional_guard_not_static_fatal():
    obj = ObjectCandidate("heap:mock", "heap", "rbx", 64, "fn", 0x1000, 0.9, ["mock object"])
    fields = [FieldCandidate(obj.id, 0x20, 16, "array", 0.9, ["array"], True)]
    instructions = [
        Instruction(
            0x1030,
            4,
            "lea",
            "rdi, [rbx + 0x20]",
            operands=[
                Operand("reg", "rdi", reg="rdi"),
                Operand("mem", "[rbx+0x20]", mem_base="rbx", mem_disp=0x20),
            ],
        ),
        Instruction(
            0x1034,
            5,
            "mov",
            "edx, 0x10",
            operands=[Operand("reg", "edx", reg="edx"), Operand("imm", "0x10", imm=0x10)],
        ),
        Instruction(0x1039, 5, "call", "memcpy"),
    ]

    accesses = recover_memory_accesses(_image(), [obj], fields, instructions, [_function(instructions)])
    memcpy_access = [access for access in accesses if access.address == 0x1039][0]

    assert memcpy_access.needs_check
    assert not memcpy_access.fatal_check
    assert memcpy_access.optional_warning


def test_oversized_fixed_width_write_is_optional_warning():
    obj = _object()
    fields = [FieldCandidate(obj.id, 0, 4, "array", 0.95, ["array"], True)]
    instructions = [
        Instruction(
            0x1030,
            4,
            "mov",
            "qword ptr [rdi], 0",
            operands=[
                Operand("mem", "[rdi]", size=8, access="write", mem_base="rdi", mem_disp=0),
                Operand("imm", "0", imm=0),
            ],
        )
    ]

    access = recover_memory_accesses(_image(), [obj], fields, instructions, [_function(instructions)])[0]

    assert access.needs_check
    assert not access.fatal_check
    assert access.optional_warning


def test_alias_tracking_handles_heap_slot_add_sub_and_indexed_access():
    obj = ObjectCandidate("heap:mock", "heap", "[rbp-0x8]", 64, "fn", 0x1000, 0.9, ["mock heap slot"])
    fields = [FieldCandidate(obj.id, 0x1c, 16, "array", 0.9, ["array"], True)]
    instructions = [
        Instruction(
            0x1040,
            4,
            "mov",
            "rbx, qword ptr [rbp - 0x8]",
            operands=[
                Operand("reg", "rbx", reg="rbx"),
                Operand("mem", "[rbp-0x8]", size=8, access="read", mem_base="rbp", mem_disp=-0x8),
            ],
        ),
        Instruction(
            0x1044,
            4,
            "add",
            "rbx, 0x20",
            operands=[Operand("reg", "rbx", reg="rbx"), Operand("imm", "0x20", imm=0x20)],
        ),
        Instruction(
            0x1048,
            4,
            "sub",
            "rbx, 0x4",
            operands=[Operand("reg", "rbx", reg="rbx"), Operand("imm", "0x4", imm=0x4)],
        ),
        Instruction(
            0x104c,
            4,
            "mov",
            "byte ptr [rbx + rcx], al",
            operands=[
                Operand(
                    "mem",
                    "[rbx+rcx]",
                    size=1,
                    access="write",
                    mem_base="rbx",
                    mem_index="rcx",
                    mem_scale=1,
                    mem_disp=0,
                ),
                Operand("reg", "al", reg="al"),
            ],
        ),
    ]

    access = recover_memory_accesses(_image(), [obj], fields, instructions, [_function(instructions)])[-1]

    assert access.static_offset == 0x1c
    assert access.offset_expr == "0x1c+rcx"
    assert access.needs_check
    assert access.reason == "indexed access into array field"
