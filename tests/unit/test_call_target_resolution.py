from boasan.access_analysis import _call_target_name as _access_call_target_name
from boasan.field_recovery import _update_aliases
from boasan.ir import BinaryInfo, Function, Instruction, ObjectCandidate, Operand, RelocInfo, SectionInfo
from boasan.object_recovery import _call_target_name, _plt_stub_map, recover_heap_objects


def test_containing_function_name_does_not_override_plt_call_target():
    image = BinaryInfo(
        path="mock",
        arch="x64",
        entry=0x200,
        text_base=0x200,
        text_bytes=b"",
        sections=[SectionInfo(".plt.sec", 0x100, 0, 32, 0x4)],
        relocations=[RelocInfo(".rela.plt", 0, "7", "malloc", is_plt=True),
                     RelocInfo(".rela.plt", 8, "7", "memcpy", is_plt=True)],
    )
    function_name = "CWE122_char_type_overrun_memcpy_bad"
    instructions = [
        Instruction(0x200, 5, "mov", "edi, 0x50",
                    operands=[Operand("reg", "edi", reg="edi", size=4),
                              Operand("imm", "0x50", imm=0x50)],
                    function=function_name),
        Instruction(0x205, 5, "call", "0x100",
                    operands=[Operand("imm", "0x100", imm=0x100)],
                    function=function_name, symbol=function_name),
        Instruction(0x20a, 4, "mov", "qword ptr [rbp-8], rax",
                    operands=[Operand("mem", "[rbp-8]", mem_base="rbp", mem_disp=-8, size=8),
                              Operand("reg", "rax", reg="rax", size=8)],
                    function=function_name),
    ]
    plt = _plt_stub_map(image)
    assert _call_target_name(image, instructions[1], plt) == "malloc"
    objects = recover_heap_objects(
        image, instructions,
        [Function(0x200, 0x20e, instructions, name=function_name)],
    )
    assert len(objects) == 1
    assert objects[0].size == 0x50


def test_allocator_return_alias_uses_allocated_object_not_parameter_proxy():
    site = 0x205
    objects = [
        ObjectCandidate("heap:0x205", "heap", "[rbp-8]", 80, "caller", site, 0.9),
        ObjectCandidate("heaparg:callee:rdi:0x205", "heap", "rdi", 80, "callee", site, 0.7),
    ]
    call = Instruction(site, 5, "call", "0x100", operands=[Operand("imm", "0x100", imm=0x100)])
    aliases = {}
    _update_aliases(aliases, objects, call)
    assert aliases["rax"][0] == "heap:0x205"


def test_direct_bulk_tail_jump_resolves_only_at_import_plt():
    image = BinaryInfo(
        path="mock", arch="x64", entry=0x200, text_base=0x200,
        text_bytes=b"", sections=[SectionInfo(".plt.sec", 0x100, 0, 32, 0x4)],
        relocations=[RelocInfo(".rela.plt", 0, "7", "malloc", is_plt=True),
                     RelocInfo(".rela.plt", 8, "7", "memcpy", is_plt=True)],
    )
    plt = _plt_stub_map(image)
    imported = Instruction(0x200, 5, "jmp", "0x110",
                           operands=[Operand("imm", "0x110", imm=0x110)])
    local = Instruction(0x205, 5, "jmp", "0x250",
                        operands=[Operand("imm", "0x250", imm=0x250)])
    allocator = Instruction(0x20a, 5, "jmp", "0x100",
                            operands=[Operand("imm", "0x100", imm=0x100)])
    assert _call_target_name(image, imported, plt) == "memcpy"
    assert _access_call_target_name(image, imported, plt) == "memcpy"
    for instruction in (local, allocator):
        assert _call_target_name(image, instruction, plt) is None
        assert _access_call_target_name(image, instruction, plt) is None
