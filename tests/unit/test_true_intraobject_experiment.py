import shutil
import sys

import pytest

from boasan.metadata import read_json
from boasan.true_intraobject_experiment import (
    ExperimentResult,
    run_true_intraobject_experiment,
    summarize_experiment,
    write_true_intraobject_suite,
)


def test_write_true_intraobject_suite_manifest_and_metadata(tmp_path):
    manifest = write_true_intraobject_suite(tmp_path / "suite", case_count=12, field_sizes=[16])

    assert len(manifest["cases"]) == 12
    assert sum(1 for case in manifest["cases"] if case["expected_bug"]) == 6
    assert (tmp_path / "suite" / "manifest.json").exists()
    assert (tmp_path / "suite" / "boasan_preload.meta").read_text(encoding="utf-8").splitlines()[-1] == "20 0 16 3 100"

    on_disk = read_json(tmp_path / "suite" / "manifest.json")
    assert on_disk["cases"][0]["bug_class"] == "true intra-object field overflow"


def test_summarize_experiment_reports_recall_and_false_positive_rate():
    results = [
        ExperimentResult(
            "bug_bulk",
            True,
            "memcpy",
            "bulk",
            boasan_preload_reported=True,
            boasan_trap_reported=True,
            source_oracle_reported=True,
        ),
        ExperimentResult(
            "bug_loop",
            True,
            "loop",
            "indexed",
            boasan_preload_reported=False,
            boasan_trap_reported=True,
            source_oracle_reported=True,
        ),
        ExperimentResult(
            "good",
            False,
            "memcpy",
            "bulk",
            boasan_preload_reported=False,
            boasan_trap_reported=False,
            source_oracle_reported=False,
        ),
    ]

    summary = summarize_experiment(results)

    assert summary["boasan_preload"]["true_positive"] == 1
    assert summary["boasan_preload"]["recall"] == 0.5
    assert summary["boasan_preload"]["false_positive_rate"] == 0.0
    assert summary["boasan_trap_patch"]["recall"] == 1.0
    assert summary["source_oracle"]["recall"] == 1.0
    assert summary["by_pattern"]["boasan_preload"]["indexed"]["recall"] == 0.0


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="LD_PRELOAD smoke uses Linux dynamic linking")
def test_true_intraobject_experiment_linux_smoke(tmp_path):
    if shutil.which("cc") is None:
        pytest.skip("cc is unavailable")

    suite = tmp_path / "suite"
    out = tmp_path / "out"
    write_true_intraobject_suite(suite, case_count=12, field_sizes=[16])
    _results, summary = run_true_intraobject_experiment(suite, out, compile_timeout=30, run_timeout=10)

    assert summary["case_count"] == 12
    assert summary["asan"]["true_positive"] == 0
    # Exact-allocation byte operations are ambiguous without member intent:
    # memcpy, memmove, memset and bounded string-copy shapes lose coverage.
    assert summary["boasan_preload"]["true_positive"] == 1
    assert summary["boasan_preload"]["false_negative"] == 5
    assert summary["boasan_preload"]["false_positive"] == 0
    assert summary["boasan_trap_patch"]["true_positive"] == 2
    assert summary["boasan_trap_patch"]["false_negative"] == 4
    assert summary["boasan_trap_patch"]["false_positive"] == 0
    assert summary["source_oracle"]["true_positive"] == 6
    assert summary["source_oracle"]["false_positive"] == 0
