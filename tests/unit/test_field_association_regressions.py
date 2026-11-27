from boasan.field_recovery import (
    _FieldEvidence, _ambiguous_trailing_scalar,
    _candidate_from_evidence,
    _collect_fill_evidence, _collect_memory_access_evidence,
    _demote_reused_heap_slots, _literal_stack_arg_before,
    _discount_adjacent_aggregate_store,
    _seed_subobject_fields,
    _shrink_site_arrays_to_boundaries,
    recover_field_candidates,
)
from boasan.ir import BinaryInfo, FieldCandidate, Function, Instruction, ObjectCandidate, Operand, RelocInfo, SectionInfo
from boasan.backends.e9patch_backend import E9BulkCheckPoint, build_e9_bulk_check_rules, render_e9_call_helper_c


def reg(name, size=8):
    return Operand("reg", name, reg=name, size=size)


def memory(base, offset, size, access="read", index=None):
    return Operand("mem", "memory", mem_base=base, mem_disp=offset, size=size, access=access, mem_index=index)


def test_address_temporary_alone_does_not_split_array():
    obj = ObjectCandidate("heap:0x100", "heap", "rdi", 20, "fn", 0x100, .9, [])
    ins = [
        Instruction(0x110, 4, "mov", "indexed", operands=[memory("rdi", 0, 1, "write", "rcx"), reg("al", 1)]),
        Instruction(0x114, 4, "lea", "temporary", operands=[reg("rax"), memory("rdi", 4, 8)]),
        Instruction(0x118, 4, "mov", "member", operands=[memory("rdi", 16, 4, "write"), reg("eax", 4)]),
    ]
    image = BinaryInfo(path="mock", arch="x64", entry=0x100, text_base=0x100, text_bytes=b"")
    fields = recover_field_candidates(image, [obj], ins, [Function(0x100, 0x120, ins, name="fn")])
    assert next(f for f in fields if f.offset == 0).size == 16


def test_bulk_helper_uses_live_base_instead_of_cached_access_address():
    point = E9BulkCheckPoint(0x100, 96, 8, 64, 0, "check", "call memcpy", "memcpy", "rdi", "rdx", "rsi", "field", "rbx", 0)
    rules = build_e9_bulk_check_rules([point])
    assert "rbx, 0, rdi, rdx" in rules[0].patch
    helper = render_e9_call_helper_c([], bulk_points=[point], e9_stdlib="/tmp/e9stdlib.c")
    assert "uintptr_t object_base = (uintptr_t)base - adjust;" in helper
    assert "if (access_addr == object_base && access_size == object_size) return;" in helper
    assert "check_object_base" not in helper


def test_heap_member_reload_retains_child_field_ownership():
    owner = ObjectCandidate("heap:0x100", "heap", "r12", 48, "fn", 0x100, .9, [])
    child = ObjectCandidate("heap:0x108", "heap", "r13", 48, "fn", 0x108, .9, [])
    ins = [
        Instruction(0x100, 5, "call", "malloc"),
        Instruction(0x105, 3, "mov", "r12, rax", operands=[reg("r12"), reg("rax")]),
        Instruction(0x108, 5, "call", "malloc"),
        Instruction(0x10d, 3, "mov", "r13, rax", operands=[reg("r13"), reg("rax")]),
        Instruction(0x110, 4, "mov", "[r12+8], r13", operands=[memory("r12", 8, 8, "write"), reg("r13")]),
        Instruction(0x114, 4, "mov", "rax, [r12+8]", operands=[reg("rax"), memory("r12", 8, 8)]),
        Instruction(0x118, 4, "lea", "rdi, [rax+16]", operands=[reg("rdi"), memory("rax", 16, 8)]),
        Instruction(0x11c, 5, "call", "0x2000", operands=[Operand("imm", "0x2000", imm=0x2000)]),
        Instruction(0x121, 4, "mov", "[r13+32], 1", operands=[memory("r13", 32, 8, "write"), Operand("imm", "1", imm=1)]),
    ]
    image = BinaryInfo(path="mock", arch="x64", entry=0x100, text_base=0x100, text_bytes=b"",
                       sections=[SectionInfo(".plt.sec", 0x2000, 0, 16, 0x4)],
                       relocations=[RelocInfo(".rela.plt", 0, "7", "memset", is_plt=True)])
    fields = recover_field_candidates(image, [owner, child], ins, [Function(0x100, 0x125, ins, name="fn")])
    child_array = next(field for field in fields if field.object_id == child.id and field.offset == 16)
    assert child_array.kind == "array"
    assert child_array.size == 16


def test_whole_object_vector_fill_is_not_field_boundary_evidence():
    obj = ObjectCandidate("heap:0x100", "heap", "rdi", 48, "fn", 0x100, .9, [])
    ins = [Instruction(0x110 + offset, 4, "movups", "fill", operands=[
        memory("rdi", offset, 16, "write"), reg("xmm0", 16),
    ]) for offset in (0, 16, 32)]
    bucket = {}
    ignored = _collect_fill_evidence(bucket, [obj], ins)
    _collect_memory_access_evidence(bucket, [obj], ins, whole_object_fill_sites=ignored)
    assert ignored == {(obj.id, insn.address) for insn in ins}
    assert bucket == {}


def test_distinct_allocations_reusing_one_stack_slot_are_not_fatal_fields():
    objects = [
        ObjectCandidate("heap:0x100", "heap", "[rbp-0x58]", 96, "fn", 0x100, .9, []),
        ObjectCandidate("heap:0x110", "heap", "[rbp-0x58]", 96, "fn", 0x110, .9, []),
    ]
    fields = [FieldCandidate(obj.id, 8, 52, "array", .9, [], True) for obj in objects]
    _demote_reused_heap_slots(objects, fields)
    assert all(field.confidence < .8 and not field.allow_intra_object_check for field in fields)
    assert all("multiple heap allocation origins" in field.evidence[-1] for field in fields)


def test_realloc_continuation_is_not_a_second_independent_layout():
    objects = [
        ObjectCandidate("heap:0x100", "heap", "[rbp-0x58]", 96, "fn", 0x100, .9, ["calls malloc"]),
        ObjectCandidate("heap:0x110", "heap", "[rbp-0x58]", 96, "fn", 0x110, .9, ["calls realloc"]),
    ]
    fields = [FieldCandidate(obj.id, 8, 52, "array", .9, [], True) for obj in objects]
    _demote_reused_heap_slots(objects, fields)
    assert all(field.confidence == .9 and field.allow_intra_object_check for field in fields)


def test_bulk_length_slice_follows_literal_frame_slot_without_crossing_branch():
    ins = [
        Instruction(0x100, 4, "mov", "slot=24", operands=[
            memory("rbp", -0x70, 8, "write"), Operand("imm", "24", imm=24),
        ]),
        Instruction(0x104, 4, "mov", "rax=slot", operands=[reg("rax"), memory("rbp", -0x70, 8)]),
        Instruction(0x108, 4, "mov", "rdx=rax", operands=[reg("rdx"), reg("rax")]),
        Instruction(0x10c, 5, "call", "memcpy"),
    ]
    assert _literal_stack_arg_before(ins, 3, "rdx") == 24
    ins.insert(1, Instruction(0x102, 2, "jne", "0x104"))
    assert _literal_stack_arg_before(ins, 4, "rdx") is None


def test_isolated_last_byte_probe_does_not_create_flexible_array_member():
    obj = ObjectCandidate("heap:0x100", "heap", "rdi", 152, "fn", 0x100, .9, [])
    ins = [
        Instruction(0x110, 4, "lea", "array", operands=[reg("rbx"), memory("rdi", 8, 8)]),
        Instruction(0x114, 4, "mov", "indexed", operands=[memory("rbx", 0, 1, "write", "rcx"), reg("al", 1)]),
        Instruction(0x118, 4, "movzx", "probe", operands=[reg("eax", 4), memory("rdi", 151, 1)]),
    ]
    image = BinaryInfo(path="mock", arch="x64", entry=0x100, text_base=0x100, text_bytes=b"")
    fields = recover_field_candidates(image, [obj], ins, [Function(0x100, 0x120, ins, name="fn")])
    assert next(f for f in fields if f.offset == 8).size == 144
    assert all(f.offset != 151 for f in fields)


def test_constant_aggregate_copy_with_read_only_member_is_not_fatal():
    from boasan.field_recovery import _candidate_from_evidence
    obj = ObjectCandidate("heap:1", "heap", "rdi", 88, "fn", 1, .9, [])
    evidence = _FieldEvidence(object_id=obj.id, offset=32, routine_count=1,
                              exact_lengths=[28], ambiguous_boundary=True)
    candidate = _candidate_from_evidence(obj, evidence, 56)
    assert candidate is not None
    assert candidate.size == 24
    assert not candidate.allow_intra_object_check


def test_single_trailing_wide_store_does_not_prove_member_boundary():
    parent = _FieldEvidence("heap:1", 0, routine_count=1, exact_lengths=[64])
    trailing = _FieldEvidence("heap:1", 60, widths=[4], constant_accesses=1,
                              access_sites=[0x110], write_sites=[0x110])
    assert _ambiguous_trailing_scalar(parent, trailing, 64)
    trailing.constant_accesses = 2
    assert not _ambiguous_trailing_scalar(parent, trailing, 64)


def test_negative_displacement_with_index_is_not_a_field_start():
    obj = ObjectCandidate("heap:1", "heap", "rbx", 144, "fn", 1, .9, [])
    evidence = _FieldEvidence(obj.id, -32768, indexed_count=1, widths=[8])
    assert _candidate_from_evidence(obj, evidence, 0) is None


def test_subobject_field_requires_independent_parent_boundary():
    parent = ObjectCandidate("heap:1", "heap", "rbx", 64, "caller", 1, .9, [])
    child = ObjectCandidate("heaparg:callee:rsi:0x1:off_10", "heap", "rsi", 48,
                            "callee", 1, .88, [], parent.id, 16, 32)
    fields = [FieldCandidate(parent.id, 32, 4, "scalar", .7, ["fixed write"]),
              FieldCandidate(child.id, 0, 48, "array", .6, ["strcpy destination"])]
    seeded = _seed_subobject_fields([parent, child], fields)
    field = next(field for field in seeded if field.object_id == child.id)
    assert (field.size, field.kind, field.confidence, field.allow_intra_object_check) == (16, "array", .88, True)

    child.subobject_bound_hint = 8
    ambiguous = _seed_subobject_fields([parent, child], fields)
    assert next(field for field in ambiguous if field.object_id == child.id).confidence == .6


def test_sibling_members_bound_nonzero_array_field():
    objects = [ObjectCandidate("heap:1", "heap", "rbx", 512, "fn", 0x100, .9, [])]
    fields = [
        FieldCandidate("heap:1", 32, 480, "array", .6, ["indexed"]),
        FieldCandidate("heap:1", 288, 8, "pointer", .8, ["load"]),
        FieldCandidate("heap:1", 296, 8, "pointer", .8, ["load"]),
    ]
    bounded = _shrink_site_arrays_to_boundaries(objects, fields)[0]
    assert (bounded.size, bounded.confidence, bounded.independent_boundary) == (256, .86, True)


def test_single_neighbor_does_not_prove_dynamic_bulk_boundary():
    objects = [ObjectCandidate("heap:1", "heap", "rbx", 512, "fn", 0x100, .9, [])]
    fields = [
        FieldCandidate("heap:1", 32, 480, "array", .6, ["indexed"]),
        FieldCandidate("heap:1", 288, 8, "pointer", .8, ["load"]),
    ]
    bounded = _shrink_site_arrays_to_boundaries(objects, fields)[0]
    assert bounded.size == 256
    assert not bounded.independent_boundary
    assert bounded.confidence == .6


def test_sibling_offset_does_not_split_explicit_aggregate_fill():
    objects = [ObjectCandidate("heap:1", "heap", "rbx", 512, "fn", 0x100, .9, [])]
    fields = [
        FieldCandidate("heap:1", 288, 64, "array", .99, ["64-byte memset"], True,
                       exact_bulk_lengths=(64,)),
        FieldCandidate("heap:1", 320, 32, "array", .86, ["indexed"]),
    ]
    bounded = _shrink_site_arrays_to_boundaries(objects, fields)[0]
    assert bounded.size == 64
    assert not bounded.independent_boundary


def test_vectorized_scalar_initialization_preserves_two_read_boundaries():
    first = _FieldEvidence("heap:1", 24, widths=[16, 8], read_widths=[8],
                           write_widths=[16], constant_accesses=2)
    second = _FieldEvidence("heap:1", 32, widths=[8], read_widths=[8],
                            constant_accesses=1)
    _discount_adjacent_aggregate_store(first, second)
    assert first.widths == [8]
    candidate = _candidate_from_evidence(
        ObjectCandidate("heap:1", "heap", "rbx", 40, "fn", 1, .9, []), first, 32,
    )
    assert candidate is not None and candidate.size == 8 and candidate.confidence >= .7


def test_wide_read_or_missing_neighbor_does_not_discount_store():
    first = _FieldEvidence("heap:1", 24, widths=[16, 8], read_widths=[16, 8],
                           write_widths=[16], constant_accesses=2)
    second = _FieldEvidence("heap:1", 32, widths=[8], read_widths=[8],
                            constant_accesses=1)
    _discount_adjacent_aggregate_store(first, second)
    assert first.widths == [16, 8]
    first.read_widths = [8]
    second.read_widths = []
    _discount_adjacent_aggregate_store(first, second)
    assert first.widths == [16, 8]
