from pathlib import Path

from boasan import binary_corpus
from boasan.binary_corpus import BinaryCorpusItem, inventory_binary_corpus, run_binary_corpus_batch


def test_inventory_binary_corpus_finds_x86_64_elf_and_trigger(tmp_path):
    root = tmp_path / "corpus"
    app = root / "LAVA-M" / "base64" / "bin"
    app.mkdir(parents=True)
    binary = app / "base64"
    binary.write_bytes(
        b"\x7fELF"
        + b"\x02"
        + b"\x01"
        + b"\x01"
        + b"\x00" * 9
        + b"\x02\x00"
        + b"\x3e\x00"
        + b"\x01\x00\x00\x00"
        + b"\x00" * 64
    )
    (root / "LAVA-M" / "base64" / "CRASH_INPUT").write_bytes(b"boom")

    items = inventory_binary_corpus(root)

    assert len(items) == 1
    assert items[0].arch == "EM_X86_64"
    assert items[0].bits == 64
    assert items[0].dataset_hint == "lava-m"
    assert items[0].trigger_inputs == ["LAVA-M/base64/CRASH_INPUT"]


def test_inventory_binary_corpus_maps_cgc_build_binary_to_source_povs(tmp_path):
    root = tmp_path / "cb-multios"
    binary_dir = root / "build64-boasan" / "challenges" / "Demo"
    binary_dir.mkdir(parents=True)
    binary = binary_dir / "Demo"
    binary.write_bytes(
        b"\x7fELF"
        + b"\x02"
        + b"\x01"
        + b"\x01"
        + b"\x00" * 9
        + b"\x02\x00"
        + b"\x3e\x00"
        + b"\x01\x00\x00\x00"
        + b"\x00" * 64
    )
    pov = root / "challenges" / "Demo" / "pov_1" / "pov.xml"
    pov.parent.mkdir(parents=True)
    pov.write_text("<pov/>", encoding="utf-8")

    items = inventory_binary_corpus(root)

    assert len(items) == 1
    assert items[0].dataset_hint == "cgc"
    assert items[0].trigger_inputs == ["challenges/Demo/pov_1/pov.xml"]


def test_inventory_binary_corpus_skips_cgc_pov_executables(tmp_path):
    root = tmp_path / "cb-multios"
    build = root / "build64-boasan" / "challenges" / "Demo"
    build.mkdir(parents=True)
    for name in ("Demo", "pov_1.pov"):
        (build / name).write_bytes(
            b"\x7fELF"
            + b"\x02"
            + b"\x01"
            + b"\x01"
            + b"\x00" * 9
            + b"\x02\x00"
            + b"\x3e\x00"
            + b"\x01\x00\x00\x00"
            + b"\x00" * 64
        )

    items = inventory_binary_corpus(root)

    assert [item.path for item in items] == ["build64-boasan/challenges/Demo/Demo"]


def test_batch_binaries_passes_compact_budget_args_and_summarizes_degraded(tmp_path, monkeypatch):
    root = tmp_path / "corpus"
    root.mkdir()
    binary = root / "demo"
    binary.write_bytes(b"\x7fELF")
    item = BinaryCorpusItem(
        id="demo",
        path="demo",
        arch="EM_X86_64",
        bits=64,
        stripped=False,
        size=4,
        dataset_hint="unknown",
    )
    calls = []

    monkeypatch.setattr(binary_corpus, "inventory_binary_corpus", lambda *args, **kwargs: [item])

    def fake_run_analyze(path, out_dir, timeout, analyze_args=None):
        calls.append((path, out_dir, timeout, analyze_args or []))
        return True, {
            "function_count": 2,
            "recovered_object_count": 1,
            "recovered_field_count": 1,
            "high_confidence_array_field_count": 1,
            "instrumentation_point_count": 3,
            "fatal_check_count": 2,
            "optional_warning_count": 1,
            "point_counts_by_kind": {"field_check": 3},
            "degraded": True,
            "skipped_function_count": 1,
            "skipped_instruction_count": 7,
            "analyzed_instruction_count": 5,
            "total_instruction_count": 12,
        }, "ok"

    monkeypatch.setattr(binary_corpus, "_run_analyze", fake_run_analyze)

    _items, results, summary = run_binary_corpus_batch(
        root,
        tmp_path / "out",
        timeout=9,
        jobs=1,
        max_disasm_instructions=2,
        max_text_bytes=3,
        max_cfg_nodes=4,
        max_function_instructions=5,
        max_analyzed_instructions=6,
        max_access_objects=7,
    )

    assert results[0].degraded is True
    assert summary["degraded_count"] == 1
    assert summary["degraded_analyzed_count"] == 1
    assert summary["nondegraded_analyzed_count"] == 0
    assert summary["nondegraded_fatal_check_case_rate"] is None
    assert summary["raw_fatal_check_case_rate"] == 1.0
    assert summary["total_skipped_functions"] == 1
    assert summary["total_skipped_instructions"] == 7
    assert calls[0][2] == 9
    assert "--compact" in calls[0][3]
    assert calls[0][3] == [
        "--compact",
        "--max-disasm-instructions", "2",
        "--max-text-bytes", "3",
        "--max-cfg-nodes", "4",
        "--max-function-instructions", "5",
        "--max-analyzed-instructions", "6",
        "--max-access-objects", "7",
    ]
