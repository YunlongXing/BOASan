from boasan.access_analysis import _field_for_offset, analyze_accesses, is_field_sensitive_candidate, recover_memory_accesses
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


def test_dynamic_bulk_needs_check_only_with_independent_member_boundary():
    obj = ObjectCandidate("heap:mock", "heap", "rbx", 512, "fn", 0x1000, 0.9, [])
    instructions = [
        Instruction(0x1030, 4, "lea", "rdi, [rbx + 0x20]", operands=[
            Operand("reg", "rdi", reg="rdi"),
            Operand("mem", "[rbx+0x20]", mem_base="rbx", mem_disp=0x20),
        ]),
        Instruction(0x1034, 5, "call", "memset"),
    ]
    image = _image()
    image.imported_functions.add("memset")
    bounded = FieldCandidate(obj.id, 32, 256, "array", .86, ["neighbors"], True, True)
    access = next(a for a in recover_memory_accesses(
        image, [obj], [bounded], instructions, [_function(instructions)]) if a.address == 0x1034)
    assert access.access_size == 0
    assert access.needs_check and access.fatal_check and access.may_cross_field

    unbounded = FieldCandidate(obj.id, 32, 256, "array", .86, ["ambiguous"], True)
    access = next(a for a in recover_memory_accesses(
        image, [obj], [unbounded], instructions, [_function(instructions)]) if a.address == 0x1034)
    assert not access.fatal_check


def test_exact_field_start_wins_over_overlapping_earlier_scalar():
    fields = [
        FieldCandidate("heap:mock", 16, 400, "scalar", .8, ["broad candidate"]),
        FieldCandidate("heap:mock", 288, 64, "array", .86, ["member boundary"], True, True),
    ]
    assert _field_for_offset(fields, 288) is fields[1]
    assert _field_for_offset(fields, 320) is fields[1]
    assert _field_for_offset(fields, 48) is fields[0]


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


def test_dynamic_cursor_with_static_offset_past_field_is_not_attributed_to_prior_array():
    obj = _object()
    fields = [FieldCandidate(obj.id, 0, 16, "array", 0.9, ["array"], True)]
    instructions = [
        Instruction(0x1010, 3, "mov", "rax, rdi", operands=[
            Operand("reg", "rax", reg="rax", size=8),
            Operand("reg", "rdi", reg="rdi", size=8),
        ]),
        Instruction(0x1013, 3, "add", "rax, rcx", operands=[
            Operand("reg", "rax", reg="rax", size=8),
            Operand("reg", "rcx", reg="rcx", size=8),
        ]),
        Instruction(0x1016, 3, "add", "rax, 16", operands=[
            Operand("reg", "rax", reg="rax", size=8),
            Operand("imm", "16", imm=16),
        ]),
        Instruction(0x1019, 3, "mov", "byte ptr [rax], 1", operands=[
            Operand("mem", "[rax]", size=1, access="write", mem_base="rax"),
            Operand("imm", "1", imm=1),
        ]),
    ]
    accesses = recover_memory_accesses(_image(), [obj], fields, instructions, [_function(instructions)])
    assert not any(access.instr_addr == 0x1019 and access.fatal_check for access in accesses)


def test_constant_plus_heap_pointer_is_not_a_dynamic_array_access():
    from boasan.access_analysis import _update_aliases
    from boasan.pointer_state import instruction_states

    obj = ObjectCandidate("heap:mock", "heap", "rcx", 304, "fn", 0x1000, 0.9, ["malloc result"])
    fields = [
        FieldCandidate(obj.id, 0, 284, "array", 0.9, ["array"], True),
        FieldCandidate(obj.id, 284, 20, "scalar", 0.9, ["tail"]),
    ]
    instructions = [
        Instruction(0x1014, 5, "mov", "edx, 304", operands=[
            Operand("reg", "edx", reg="edx", size=4), Operand("imm", "304", imm=304),
        ]),
        Instruction(0x1019, 2, "mov", "esi, edx", operands=[
            Operand("reg", "esi", reg="esi", size=4), Operand("reg", "edx", reg="edx", size=4),
        ]),
        Instruction(0x101b, 3, "add", "rsi, rcx", operands=[
            Operand("reg", "rsi", reg="rsi", size=8), Operand("reg", "rcx", reg="rcx", size=8),
        ]),
        Instruction(0x101e, 4, "lea", "rdi, [rsi+8]", operands=[
            Operand("reg", "rdi", reg="rdi", size=8),
            Operand("mem", "[rsi+8]", mem_base="rsi", mem_disp=8),
        ]),
        Instruction(0x1022, 4, "mov", "[rdi-16], rax", operands=[
            Operand("mem", "[rdi-16]", size=8, access="write", mem_base="rdi", mem_disp=-16),
            Operand("reg", "rax", reg="rax", size=8),
        ]),
    ]
    states = instruction_states([obj], instructions, _update_aliases)
    assert states[0x1022].get("rdi") == (obj.id, 312, False), states
    accesses = recover_memory_accesses(_image(), [obj], fields, instructions, [_function(instructions)])
    tail_write = [access for access in accesses if access.instr_addr == 0x1022]
    assert len(tail_write) == 1
    assert tail_write[0].static_offset == 296
    assert not tail_write[0].fatal_check
