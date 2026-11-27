from boasan.field_recovery import _update_aliases, _relative_offset_with_alias
from boasan.ir import Instruction, ObjectCandidate, Operand
from boasan.pointer_state import entry_aliases, instruction_states


def reg(name, size=8):
    return Operand("reg", name, reg=name, size=size)


def mem(base, disp=0):
    return Operand("mem", "spill", mem_base=base, mem_disp=disp, size=8)


def test_allocator_return_and_stack_spill_roundtrip():
    obj = ObjectCandidate("heap:100", "heap", "rbx", 64, "fn", 100, .9, [])
    call = Instruction(100, 5, "call", "malloc")
    state = entry_aliases([obj], [call])
    assert not state
    _update_aliases(state, [obj], call)
    _update_aliases(state, [obj], Instruction(105, 4, "mov", "spill", operands=[mem("rbp", -24), reg("rax")]))
    _update_aliases(state, [obj], Instruction(109, 4, "mov", "reload", operands=[reg("rdi"), mem("rbp", -24)]))
    assert state["rdi"] == (obj.id, 0, False)


def test_heap_member_pointer_roundtrip_and_invalidation():
    from boasan.access_analysis import _update_aliases as update_access_aliases

    owner = ObjectCandidate("heap:owner", "heap", "rdi", 48, "fn", 1, .9, [])
    child = ObjectCandidate("heap:child", "heap", "r12", 80, "fn", 2, .9, [])
    objects = [owner, child]
    store = Instruction(10, 4, "mov", "[rdi+8], r12", operands=[mem("rdi", 8), reg("r12")])
    load = Instruction(14, 4, "mov", "rax, [rdi+8]", operands=[reg("rax"), mem("rdi", 8)])
    overwrite = Instruction(18, 4, "mov", "[rdi+8], 0", operands=[mem("rdi", 8), Operand("imm", "0", imm=0)])
    wide_overwrite = Instruction(20, 4, "movups", "[rdi], xmm0", operands=[Operand("mem", "[rdi]", mem_base="rdi", size=16, access="write"), reg("xmm0", 16)])
    for transfer in (_update_aliases, update_access_aliases):
        state = entry_aliases(objects, [])
        transfer(state, objects, store)
        transfer(state, objects, load)
        assert state["rax"] == (child.id, 0, False)
        transfer(state, objects, overwrite)
        transfer(state, objects, load)
        assert "rax" not in state
        transfer(state, objects, store)
        transfer(state, objects, wide_overwrite)
        transfer(state, objects, load)
        assert "rax" not in state
        transfer(state, objects, store)
        transfer(state, objects, Instruction(22, 5, "call", "unknown"))
        transfer(state, objects, load)
        assert "rax" not in state
        state = entry_aliases(objects, [])
        state["r12"] = (child.id, 16, True)
        transfer(state, objects, store)
        transfer(state, objects, load)
        assert "rax" not in state


def test_heap_member_provenance_requires_all_join_paths():
    owner = ObjectCandidate("heap:owner", "heap", "rdi", 48, "fn", 1, .9, [])
    child = ObjectCandidate("heap:child", "heap", "r12", 80, "fn", 2, .9, [])
    ins = [
        branch(100, 108),
        Instruction(102, 4, "mov", "[rdi+8], r12", operands=[mem("rdi", 8), reg("r12")]),
        branch(106, 112, "jmp"),
        Instruction(108, 4, "mov", "[rdi+8], 0", operands=[mem("rdi", 8), Operand("imm", "0", imm=0)]),
        Instruction(112, 4, "mov", "rax, [rdi+8]", operands=[reg("rax"), mem("rdi", 8)]),
    ]
    states = instruction_states([owner, child], ins, _update_aliases)
    assert not any(key.startswith("heapmember:") for key in states[112])


def test_advancing_access_uses_proven_stack_spill_as_live_base():
    from boasan.access_analysis import recover_memory_accesses
    from boasan.ir import BinaryInfo, FieldCandidate

    obj = ObjectCandidate("heap:0x1", "heap", "[rbp-24]", 64, "fn", 1, .9, [])
    field = FieldCandidate(obj.id, 8, 16, "array", .99, [], True)
    instructions = [
        Instruction(1, 5, "call", "malloc", function="fn"),
        Instruction(6, 4, "mov", "spill", operands=[mem("rbp", -24), reg("rax")], function="fn"),
        Instruction(10, 4, "lea", "field", operands=[reg("rax"), mem("rax", 8)], function="fn"),
        Instruction(14, 3, "add", "index", operands=[reg("rax"), reg("rcx")], function="fn"),
        Instruction(17, 3, "mov", "store", operands=[Operand("mem", "[rax]", mem_base="rax", size=1, access="write"), Operand("imm", "1", imm=1)], function="fn"),
    ]
    image = BinaryInfo(path="mock", arch="x64", entry=1, text_base=1, text_bytes=b"")
    accesses = recover_memory_accesses(image, [obj], [field], instructions)
    store = next(access for access in accesses if access.address == 17 and access.is_write)
    assert store.fatal_check
    assert store.live_base_reg is None
    assert store.live_base_stack_disp == -24


def test_register_reuse_cannot_resurrect_heap_identity():
    obj = ObjectCandidate("heap:100", "heap", "rbx", 64, "fn", 100, .9, [])
    state = {"rbx": (obj.id, 0, False)}
    ins = Instruction(120, 7, "lea", "rbx, [rip+4]", operands=[reg("rbx"), mem("rip", 4)])
    _update_aliases(state, [obj], ins)
    assert "rbx" not in state
    assert _relative_offset_with_alias(obj, ins, mem("rbx"), state)[0] is None
    _update_aliases(state, [obj], Instruction(127, 3, "mov", "rdi, rbx", operands=[reg("rdi"), reg("rbx")]))
    assert "rdi" not in state


def test_partial_register_write_kills_pointer():
    obj = ObjectCandidate("heap:100", "heap", "rbx", 64, "fn", 100, .9, [])
    state = {"rax": (obj.id, 0, False), "rbx": (obj.id, 0, False)}
    _update_aliases(state, [obj], Instruction(120, 2, "mov", "ebx, eax", operands=[reg("ebx", 4), reg("eax", 4)]))
    assert "rbx" not in state


def test_unrelated_function_register_does_not_supply_heap_argument():
    from boasan.object_recovery import recover_heap_argument_objects
    from boasan.ir import BinaryInfo, Function
    image = BinaryInfo(path="mock", arch="x64", entry=100, text_base=100, text_bytes=b"")
    obj = ObjectCandidate("heap:100", "heap", "rbx", 64, "allocator_fn", 100, .9, [])
    ins = [Instruction(200, 3, "mov", "rdi, rbx", operands=[reg("rdi"), reg("rbx")]),
           Instruction(203, 5, "call", "0x12c", operands=[Operand("imm", "300", imm=300)])]
    for instruction in ins:
        instruction.function = "unrelated_fn"
    functions = [Function(200, 208, ins, name="unrelated_fn"), Function(300, 301, [], name="target")]
    assert recover_heap_argument_objects(image, ins, [obj], functions) == []


def test_computed_copy_end_preserves_field_origin():
    from boasan.pointer_state import PointerRef, field_anchor
    obj = ObjectCandidate("heap:100", "heap", "rbx", 56, "fn", 100, .9, [])
    state = {"rbx": PointerRef(obj.id, 0, False)}
    _update_aliases(state, [obj], Instruction(110, 4, "lea", "field", operands=[reg("r8"), mem("rbx", 8)]))
    indexed = Operand("mem", "end", mem_base="r8", mem_index="rax", mem_disp=24, size=8)
    _update_aliases(state, [obj], Instruction(114, 5, "lea", "end", operands=[reg("r11"), indexed]))
    assert state["r11"][1] == 32
    assert field_anchor(mem("r11", -8), state, 24) == 8
    assert state["rbx"] == (obj.id, 0, False)


def test_direct_indexed_displacement_remains_field_origin():
    from boasan.pointer_state import PointerRef, field_anchor
    obj = ObjectCandidate("heap:100", "heap", "rdi", 80, "fn", 100, .9, [])
    state = {"rdi": PointerRef(obj.id, 0, False)}
    operand = Operand("mem", "field", mem_base="rdi", mem_index="rcx", mem_disp=32)
    assert field_anchor(operand, state, 32) == 32


def branch(address, target, mnemonic="jne"):
    return Instruction(address, 2, mnemonic, hex(target), operands=[Operand("imm", hex(target), imm=target)])


def test_conditional_field_origins_are_not_merged_into_first_field():
    obj = ObjectCandidate("heap:1", "heap", "rbx", 160, "fn", 1, .9, [])
    ins = [Instruction(1, 5, "call", "malloc"),
           Instruction(6, 3, "mov", "save", operands=[reg("rbx"), reg("rax")]),
           Instruction(9, 4, "lea", "second", operands=[reg("rax"), mem("rbx", 44)]),
           branch(13, 19),
           Instruction(15, 4, "lea", "first", operands=[reg("rax"), mem("rbx", 8)]),
           Instruction(19, 2, "cmp", "join", operands=[reg("rax"), reg("rbx")])]
    states = instruction_states([obj], ins, _update_aliases)
    assert "rax" not in states[19]
    assert states[19]["rbx"] == (obj.id, 0, False)


def test_loop_backedge_invalidates_first_iteration_base():
    obj = ObjectCandidate("heap:1", "heap", "r14", 96, "fn", 1, .9, [])
    ins = [Instruction(1, 5, "call", "malloc"),
           Instruction(6, 3, "mov", "save", operands=[reg("r14"), reg("rax")]),
           Instruction(9, 3, "mov", "store", operands=[mem("r14", 8), reg("rcx")]),
           Instruction(12, 2, "mov", "reuse", operands=[reg("eax", 4), reg("ecx", 4)]),
           branch(14, 9), Instruction(16, 1, "ret", "")]
    states = instruction_states([obj], ins, _update_aliases)
    assert "rax" not in states[9]
    assert states[9]["r14"] == (obj.id, 0, False)


def test_advancing_loop_cursor_widens_without_inventing_constant_base():
    obj = ObjectCandidate("heap:1", "heap", "rbx", 96, "fn", 1, .9, [])
    ins = [Instruction(1, 5, "call", "malloc"),
           Instruction(6, 4, "lea", "field", operands=[reg("rdi"), mem("rax", 8)]),
           Instruction(10, 2, "cmp", "loop", operands=[reg("rdi"), reg("rcx")]),
           Instruction(12, 3, "inc", "cursor", operands=[reg("rdi")]),
           branch(15, 10), Instruction(17, 1, "ret", "")]
    states = instruction_states([obj], ins, _update_aliases)
    assert states[10]["rdi"][2]
    assert states[10]["rdi"].anchor == 8


def test_conditional_move_with_distinct_fields_kills_pointer():
    obj = ObjectCandidate("heap:1", "heap", "rbx", 96, "fn", 1, .9, [])
    state = {"rax": (obj.id, 8, False), "rcx": (obj.id, 48, False)}
    _update_aliases(state, [obj], Instruction(12, 3, "cmovne", "fields", operands=[reg("rax"), reg("rcx")]))
    assert "rax" not in state


def test_implicit_register_definition_kills_pointer():
    obj = ObjectCandidate("heap:1", "heap", "rbx", 96, "fn", 1, .9, [])
    ins = [Instruction(1, 5, "call", "malloc"),
           Instruction(6, 3, "mul", "rcx", operands=[reg("rcx")], registers_written=["rax", "rdx", "rflags"]),
           Instruction(9, 1, "ret", "")]
    assert "rax" not in instruction_states([obj], ins, _update_aliases)[9]


def test_constant_increment_loop_retains_entry_field_origin():
    obj = ObjectCandidate("heap:1", "heap", "rbx", 96, "fn", 1, .9, [])
    ins = [Instruction(1, 5, "call", "malloc"),
           Instruction(6, 4, "lea", "field", operands=[reg("rdi"), mem("rax", 8)]),
           Instruction(10, 2, "cmp", "loop", operands=[reg("rdi"), reg("rcx")]),
           Instruction(12, 3, "add", "cursor", operands=[reg("rdi"), Operand("imm", "1", imm=1)]),
           branch(15, 10), Instruction(17, 1, "ret", "")]
    states = instruction_states([obj], ins, _update_aliases)
    assert states[10]["rdi"][2]
    assert states[10]["rdi"].anchor == 8


def test_bottom_condition_loop_and_lea_increment_spill():
    obj = ObjectCandidate("heap:1", "heap", "rbx", 96, "fn", 1, .9, [])
    ins = [Instruction(1, 5, "call", "malloc"),
           Instruction(6, 4, "lea", "field", operands=[reg("rdi"), mem("rax", 8)]),
           Instruction(10, 4, "mov", "save", operands=[mem("rbp", -24), reg("rdi")]),
           branch(14, 30, "jmp"),
           Instruction(16, 4, "mov", "load", operands=[reg("rdi"), mem("rbp", -24)]),
           Instruction(20, 4, "lea", "next", operands=[reg("rdx"), mem("rdi", 1)]),
           Instruction(24, 4, "mov", "save", operands=[mem("rbp", -24), reg("rdx")]),
           Instruction(30, 2, "cmp", "condition", operands=[reg("rcx"), reg("rbx")]),
           branch(32, 16), Instruction(34, 1, "ret", "")]
    states = instruction_states([obj], ins, _update_aliases)
    assert states[16]["[rbp-24]"][2]
    assert states[16]["[rbp-24]"].anchor == 8


def test_memmove_returns_destination_pointer_on_loop_backedge():
    obj = ObjectCandidate("heap:1", "heap", "rbx", 96, "fn", 1, .9, [])
    ins = [Instruction(1, 5, "call", "malloc"),
           Instruction(6, 3, "mov", "base", operands=[reg("rbx"), reg("rax")]),
           Instruction(9, 4, "lea", "field", operands=[reg("rcx"), mem("rbx", 8)]),
           branch(13, 26, "jmp"),
           Instruction(15, 3, "mov", "dest", operands=[reg("rdi"), reg("rcx")]),
           Instruction(18, 5, "call", "memmove"),
           Instruction(23, 3, "mov", "reuse", operands=[reg("rcx"), reg("rax")]),
           Instruction(26, 2, "cmp", "loop", operands=[reg("rbx"), reg("rdi")]),
           branch(28, 15), Instruction(30, 1, "ret", "")]
    states = instruction_states([obj], ins, _update_aliases, {18: "memmove"})
    assert states[15]["rcx"] == (obj.id, 8, False)
    assert states[18]["rdi"] == (obj.id, 8, False)


def test_same_size_alternative_allocations_keep_runtime_base_without_fixed_site():
    first = ObjectCandidate("heap:1", "heap", "rbx", 96, "fn", 1, .9, [])
    second = ObjectCandidate("heap:20", "heap", "rbx", 96, "fn", 20, .9, [])
    ins = [branch(0, 20), Instruction(1, 5, "call", "malloc"),
           Instruction(6, 3, "mov", "save", operands=[reg("rbx"), reg("rax")]),
           branch(9, 30, "jmp"), Instruction(20, 5, "call", "malloc"),
           Instruction(25, 3, "mov", "save", operands=[reg("rbx"), reg("rax")]),
           Instruction(30, 3, "mov", "use", operands=[reg("rdi"), reg("rbx")])]
    states = instruction_states([first, second], ins, _update_aliases)
    assert states[30]["rbx"][0] == frozenset((first.id, second.id))


def test_differently_sized_alternative_allocations_do_not_merge():
    first = ObjectCandidate("heap:1", "heap", "rbx", 96, "fn", 1, .9, [])
    second = ObjectCandidate("heap:20", "heap", "rbx", 88, "fn", 20, .9, [])
    ins = [branch(0, 20), Instruction(1, 5, "call", "malloc"),
           Instruction(6, 3, "mov", "save", operands=[reg("rbx"), reg("rax")]),
           branch(9, 30, "jmp"), Instruction(20, 5, "call", "malloc"),
           Instruction(25, 3, "mov", "save", operands=[reg("rbx"), reg("rax")]),
           Instruction(30, 3, "mov", "use", operands=[reg("rdi"), reg("rbx")])]
    assert "rbx" not in instruction_states([first, second], ins, _update_aliases)[30]
