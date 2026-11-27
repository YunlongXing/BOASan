from __future__ import annotations

import pytest

from boasan.backends.preload_metadata_backend import (
    build_preload_metadata_entries,
    generate_preload_metadata,
)
from boasan.metadata import read_json, write_json


def _heap_object(object_id: str, size: int = 20) -> dict[str, object]:
    return {
        "id": object_id,
        "kind": "heap",
        "base_expr": "rax",
        "size": size,
        "function": "main",
        "allocation_site": 0x1000,
        "confidence": 0.9,
        "evidence": ["malloc"],
    }


def test_generate_preload_metadata_from_binary_analysis_dir(tmp_path):
    analysis = tmp_path / "analysis"
    obj = _heap_object("heap:0x1000")
    fields = [
        {
            "object_id": "heap:0x1000",
            "offset": 0,
            "size": 16,
            "kind": "array",
            "confidence": 0.95,
            "allow_intra_object_check": True,
            "evidence": ["0x1010 memset rdi field length 20"],
        }
    ]
    accesses = [
        {
            "field_id": "heap:0x1000:field_0",
            "is_write": True,
            "reason": "memset bulk access to field address via rdi",
            "instruction": "call memset",
        }
    ]
    write_json(analysis / "fields.json", {"objects": [obj], "fields": fields})
    write_json(analysis / "accesses.json", {"accesses": accesses})

    result = generate_preload_metadata(
        analysis,
        tmp_path / "boasan_preload.meta",
        tmp_path / "boasan_preload.json",
    )

    assert result.entry_count == 1
    assert (tmp_path / "boasan_preload.meta").read_text(encoding="utf-8").splitlines()[-1] == "0x1000 20 0 16 3 95"
    summary = read_json(tmp_path / "boasan_preload.json")
    assert summary["entries"][0]["source"] == "bulk_access"


def test_preload_metadata_skips_weak_or_non_heap_fields():
    objects = [
        _heap_object("heap:0x1000"),
        {"id": "stack:main:[rbp-0x20]", "kind": "stack", "size": 20, "confidence": 0.95},
    ]
    fields = [
        {
            "object_id": "heap:0x1000",
            "offset": 0,
            "size": 16,
            "kind": "array",
            "confidence": 0.7,
            "allow_intra_object_check": False,
            "evidence": ["memset"],
        },
        {
            "object_id": "stack:main:[rbp-0x20]",
            "offset": 0,
            "size": 16,
            "kind": "array",
            "confidence": 0.95,
            "allow_intra_object_check": True,
            "evidence": ["memset"],
        },
    ]

    entries, skipped = build_preload_metadata_entries(objects, fields, [])

    assert entries == []
    assert {item["reason"] for item in skipped} == {"field is not high-confidence checkable", "non-heap object"}


def test_preload_metadata_skips_tiny_direct_array_fields():
    obj = _heap_object("heap:0x1000", size=31)
    fields = [
        {
            "object_id": "heap:0x1000",
            "offset": 0,
            "size": 1,
            "kind": "array",
            "confidence": 0.99,
            "allow_intra_object_check": True,
            "evidence": ["memcpy field length 18"],
        },
    ]

    entries, skipped = build_preload_metadata_entries([obj], fields, [])

    assert entries == []
    assert skipped[0]["reason"] == "field below runtime metadata minimum size"


def test_preload_metadata_emits_four_byte_bulk_field():
    obj = _heap_object("heap:0x1000", size=64)
    fields = [
        {
            "object_id": "heap:0x1000",
            "offset": 16,
            "size": 4,
            "kind": "array",
            "confidence": 0.99,
            "allow_intra_object_check": True,
            "evidence": ["0x1010 memcpy rdi field address"],
        },
    ]
    accesses = [
        {
            "field_id": "heap:0x1000:field_10",
            "is_write": True,
            "reason": "memcpy bulk access to field address via rdi",
            "instruction": "call memcpy",
        }
    ]

    entries, skipped = build_preload_metadata_entries([obj], fields, accesses)

    assert skipped == []
    assert [(entry.object_size, entry.field_offset, entry.field_size, entry.source) for entry in entries] == [
        (64, 16, 4, "bulk_access"),
    ]


def test_preload_metadata_coalesces_indexed_array_of_struct_subfields():
    obj = _heap_object("heap:0x1000", size=176)
    fields = [
        {
            "object_id": "heap:0x1000",
            "offset": 0,
            "size": 8,
            "kind": "array",
            "confidence": 0.8,
            "allow_intra_object_check": True,
            "evidence": ["0x1010 indexed access [rax]"],
        },
        {
            "object_id": "heap:0x1000",
            "offset": 8,
            "size": 72,
            "kind": "array",
            "confidence": 0.8,
            "allow_intra_object_check": True,
            "evidence": ["0x1020 indexed access [rax]"],
        },
        {
            "object_id": "heap:0x1000",
            "offset": 80,
            "size": 8,
            "kind": "scalar",
            "confidence": 0.9,
            "allow_intra_object_check": False,
            "evidence": ["following field boundary"],
        },
    ]

    entries, skipped = build_preload_metadata_entries(
        [obj],
        fields,
        [],
        require_bulk_string_evidence=False,
    )

    assert not any(item["reason"] == "coalesced indexed prefix does not end at a recovered boundary" for item in skipped)
    assert [(entry.object_size, entry.field_offset, entry.field_size, entry.source) for entry in entries] == [
        (176, 0, 80, "coalesced_indexed_subfields"),
    ]


def test_preload_metadata_can_emit_multiple_fields_for_same_object_size():
    obj = _heap_object("heap:0x1000", size=64)
    fields = [
        {
            "object_id": "heap:0x1000",
            "offset": 0,
            "size": 16,
            "kind": "array",
            "confidence": 0.91,
            "allow_intra_object_check": True,
            "evidence": ["0x1010 memset rdi field length 16"],
        },
        {
            "object_id": "heap:0x1000",
            "offset": 32,
            "size": 16,
            "kind": "array",
            "confidence": 0.92,
            "allow_intra_object_check": True,
            "evidence": ["0x1020 memcpy rdi field length 16"],
        },
    ]

    entries, skipped = build_preload_metadata_entries([obj], fields, [])

    assert skipped == []
    assert [(entry.object_size, entry.field_offset, entry.field_size) for entry in entries] == [
        (64, 0, 16),
        (64, 32, 16),
    ]


def test_preload_metadata_can_require_confirmed_bulk_access():
    obj = _heap_object("heap:0x1000", size=48)
    fields = [
        {
            "object_id": "heap:0x1000",
            "offset": 1,
            "size": 7,
            "kind": "array",
            "confidence": 0.85,
            "allow_intra_object_check": True,
            "evidence": ["0x1010 memcpy-like field evidence"],
        },
    ]

    entries, skipped = build_preload_metadata_entries(
        [obj],
        fields,
        [],
        allow_field_evidence_entries=False,
    )

    assert entries == []
    assert skipped[-1]["reason"] == "no confirmed bulk access"


def test_preload_metadata_can_emit_heap_layout_gap_array():
    obj = _heap_object("heap:0x1000", size=80)
    fields = [
        {
            "object_id": "heap:0x1000",
            "offset": 64,
            "size": 8,
            "kind": "scalar",
            "confidence": 0.9,
            "allow_intra_object_check": False,
            "evidence": ["callback pointer field"],
        },
        {
            "object_id": "heap:0x1000",
            "offset": 72,
            "size": 8,
            "kind": "scalar",
            "confidence": 0.9,
            "allow_intra_object_check": False,
            "evidence": ["state field"],
        },
    ]

    entries, skipped = build_preload_metadata_entries(
        [obj],
        fields,
        [],
        include_layout_gaps=True,
    )

    assert any(item["reason"] == "not an array field" for item in skipped)
    assert [(entry.object_size, entry.field_offset, entry.field_size, entry.source) for entry in entries] == [
        (80, 0, 64, "layout_gap"),
    ]


def test_preload_metadata_splits_large_leading_gap_into_common_prefix_array():
    obj = _heap_object("heap:0x2000", size=100)
    fields = [
        {
            "object_id": "heap:0x2000",
            "offset": 96,
            "size": 4,
            "kind": "scalar",
            "confidence": 0.9,
            "allow_intra_object_check": False,
            "evidence": ["trailing flag field"],
        },
    ]

    entries, _skipped = build_preload_metadata_entries(
        [obj],
        fields,
        [],
        include_layout_gaps=True,
    )

    assert [(entry.field_offset, entry.field_size, entry.source) for entry in entries] == [
        (0, 64, "layout_gap_common_prefix"),
        (0, 96, "layout_gap"),
    ]


def test_preload_metadata_does_not_split_gap_before_adjacent_scalar_cluster():
    obj = _heap_object("heap:0x3000", size=48)
    fields = [
        {
            "object_id": "heap:0x3000",
            "offset": 40,
            "size": 4,
            "kind": "scalar",
            "confidence": 0.9,
            "allow_intra_object_check": False,
            "evidence": ["qos policy"],
        },
        {
            "object_id": "heap:0x3000",
            "offset": 44,
            "size": 4,
            "kind": "scalar",
            "confidence": 0.9,
            "allow_intra_object_check": False,
            "evidence": ["category mask"],
        },
    ]

    entries, _skipped = build_preload_metadata_entries(
        [obj],
        fields,
        [],
        include_layout_gaps=True,
    )

    assert [(entry.field_offset, entry.field_size, entry.source) for entry in entries] == [
        (0, 40, "layout_gap"),
    ]


def test_preload_metadata_skips_layout_gap_for_ambiguous_heap_size():
    objects = [
        _heap_object("heap:0x3000", size=56),
        _heap_object("heap:0x4000", size=56),
    ]
    fields = [
        {
            "object_id": "heap:0x3000",
            "offset": 32,
            "size": 24,
            "kind": "scalar",
            "confidence": 0.9,
            "allow_intra_object_check": False,
            "evidence": ["trailing scalar"],
        },
    ]

    entries, skipped = build_preload_metadata_entries(
        objects,
        fields,
        [],
        include_layout_gaps=True,
    )

    assert entries == []
    assert any(item["reason"] == "ambiguous heap object size for layout-gap metadata" for item in skipped)


def test_preload_metadata_requires_detailed_analysis_dir(tmp_path):
    with pytest.raises(FileNotFoundError):
        generate_preload_metadata(tmp_path / "compact", tmp_path / "out.meta", tmp_path / "out.json")
