import json

from boasan.cli import main


def _write_json(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


def test_report_command_renders_pipeline_summary(tmp_path, capsys):
    out = tmp_path / "out"
    out.mkdir()
    binary = {"path": "a.out", "arch": "x64", "entry": 0x1000, "text_base": 0x1000, "is_pie": False}
    _write_json(out / "disasm.json", {"binary": binary, "functions": [{"start": 0x1000}]})
    _write_json(
        out / "objects.json",
        {
            "binary": binary,
            "object_count": 1,
            "objects": [
                {
                    "id": "heap:1000",
                    "kind": "heap",
                    "base_expr": "rbx",
                    "size": 20,
                    "confidence": 0.9,
                }
            ],
        },
    )
    _write_json(
        out / "fields.json",
        {
            "binary": binary,
            "field_count": 1,
            "fields": [
                {
                    "object_id": "heap:1000",
                    "offset": 0,
                    "size": 16,
                    "kind": "array",
                    "confidence": 0.9,
                    "allow_intra_object_check": True,
                }
            ],
        },
    )
    _write_json(
        out / "accesses.json",
        {
            "binary": binary,
            "access_count": 1,
            "fatal_check_count": 0,
            "optional_warning_count": 1,
            "accesses": [
                {
                    "instr_addr": 0x1010,
                    "field_id": "heap:1000:field_0",
                    "confidence": 0.7,
                    "needs_check": True,
                    "fatal_check": False,
                    "optional_warning": True,
                    "reason": "low confidence field",
                }
            ],
        },
    )
    _write_json(
        out / "instrumentation_plan.json",
        {
            "binary": binary,
            "instrumentation_point_count": 1,
            "points": [
                {
                    "instr_addr": 0x1010,
                    "kind": "field_check",
                    "before_or_after": "before",
                    "runtime_call": "boasan_check_field",
                    "args": ["rbx"],
                }
            ],
        },
    )

    assert main(["report", str(out)]) == 0

    captured = capsys.readouterr()
    assert "Functions: `1`" in captured.out
    assert "High-confidence array fields: `1`" in captured.out
    assert "Skipped uncertain cases: `1`" in captured.out
    assert (out / "report.md").exists()
    assert (out / "report.json").exists()

