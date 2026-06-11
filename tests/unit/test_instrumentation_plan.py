import json

from boasan.instrumentation import (
    generate_instrumentation_points,
    write_instrumentation_plan_json,
    write_instrumentation_plan_md,
)
from boasan.ir import BinaryInfo, FieldCandidate, MemoryAccess, MemoryOperand, ObjectCandidate, SectionInfo


def _image():
    return BinaryInfo(
        path="synthetic",
        arch="x64",
        entry=0x1000,
        text_base=0x1000,
        text_bytes=b"\x90" * 0x100,
        sections=[SectionInfo(".text", 0x1000, 0, 0x100, 0x6, "SHT_PROGBITS", b"\x90" * 0x100)],
    )


def test_generate_field_check_and_heap_register_points(tmp_path):
    image = _image()
    obj = ObjectCandidate("heap:1010", "heap", "rbx", 0x80, "fn", 0x1010, 0.9, [])
    field = FieldCandidate(obj.id, 0x20, 0x40, "array", 0.9, ["array"], True)
    access = MemoryAccess(
        address=0x1020,
        instruction="mov eax, [rbx+rcx*4+0x20]",
        operand=MemoryOperand("rbx", "rcx", 4, 0x20, 4, "read", "[rbx+rcx*4+0x20]"),
        access_size=4,
        access_kind="read",
        section=".text",
        object_id=obj.id,
        field_id=f"{obj.id}:field_20",
        confidence=0.9,
        reason="indexed access into array field",
        instr_addr=0x1020,
        access_expr="[rbx+rcx*4+0x20]",
        is_read=True,
        is_write=False,
        offset_expr="0x20+rcx*4",
        static_offset=0x20,
        may_cross_field=True,
        needs_check=True,
        fatal_check=True,
    )

    points = generate_instrumentation_points(image, [obj], [field], [access])

    assert [(point.kind, point.before_or_after, point.runtime_call) for point in points] == [
        ("object_register", "after", "boasan_register_object"),
        ("field_check", "before", "boasan_check_field"),
    ]

    check = [point for point in points if point.kind == "field_check"][0]
    assert check.args == [
        "rbx",
        "128",
        "32",
        "64",
        "[rbx+rcx*4+0x20]",
        "4",
        "0",
        '"0x1020"',
    ]

    register = [point for point in points if point.kind == "object_register"][0]
    assert register.args[0] == "rax"
    assert register.args[2].startswith("boasan_fields_")

    json_out = tmp_path / "out" / "instrumentation_plan.json"
    md_out = tmp_path / "out" / "instrumentation_plan.md"
    write_instrumentation_plan_json(image, [obj], [field], [access], points, json_out)
    write_instrumentation_plan_md(image, points, md_out, [obj], [field])

    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["instrumentation_point_count"] == 2
    assert data["field_metadata"][0]["fields"][0]["confidence"] == 90
    assert "boasan_check_field" in md_out.read_text(encoding="utf-8")


def test_low_confidence_warning_access_still_gets_nonfatal_plan_point():
    image = _image()
    obj = ObjectCandidate("heap:1010", "heap", "rdi", 0x40, "fn", 0x1010, 0.9, [])
    field = FieldCandidate(obj.id, 0x10, 8, "array", 0.7, ["weak array"])
    access = MemoryAccess(
        address=0x1030,
        instruction="call memset",
        operand=MemoryOperand("rdi", None, 1, 0x10, 16, "write", "[rdi+0x10]"),
        access_size=16,
        access_kind="write",
        section=".text",
        object_id=obj.id,
        field_id=f"{obj.id}:field_10",
        confidence=0.7,
        reason="memset bulk access to field address via rdi",
        instr_addr=0x1030,
        access_expr="[rdi+0x10]",
        is_write=True,
        offset_expr="0x10",
        static_offset=0x10,
        may_cross_field=True,
        needs_check=True,
        optional_warning=True,
    )

    points = generate_instrumentation_points(image, [obj], [field], [access])
    bulk = [point for point in points if point.kind == "bulk_check"][0]

    assert bulk.before_or_after == "before"
    assert bulk.args[-1] == '"0x1030"'

