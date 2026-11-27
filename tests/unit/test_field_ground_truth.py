from __future__ import annotations

from boasan.field_ground_truth import _evaluate_case, _summarize
from boasan.ir import FieldCandidate, ObjectCandidate


def test_field_ground_truth_metrics_count_extra_predicted_fields():
    case = {
        "id": "case",
        "operation": "memcpy",
        "access_pattern": "bulk",
        "expected_bug": True,
        "object_size": 20,
        "field_offset": 0,
        "field_size": 16,
    }
    objects = [
        ObjectCandidate(
            id="heap:0x1",
            kind="heap",
            base_expr="rax",
            size=20,
            function="run_case",
            allocation_site=1,
            confidence=0.9,
        )
    ]
    fields = [
        FieldCandidate(
            object_id="heap:0x1",
            offset=0,
            size=16,
            kind="array",
            confidence=0.95,
            allow_intra_object_check=True,
        ),
        FieldCandidate(
            object_id="heap:0x1",
            offset=8,
            size=8,
            kind="array",
            confidence=0.8,
            allow_intra_object_check=True,
        ),
    ]

    row = _evaluate_case(case, objects=objects, fields=fields)
    summary = _summarize([{**row, "status": "analyzed", "compile_ok": True}], config={"opt": "O0"})
    metrics = summary["metrics"]

    assert metrics["object_recovery_recall"] == 1.0
    assert metrics["field_start_recall"] == 0.5
    assert metrics["field_start_precision"] == 0.5
    assert metrics["exact_interval_recall"] == 0.5
    assert metrics["exact_interval_precision"] == 0.5
    assert metrics["failure_taxonomy"]["field_start_missing"] == 1
    assert metrics["failure_taxonomy"]["extra_field_offsets"] == 1
