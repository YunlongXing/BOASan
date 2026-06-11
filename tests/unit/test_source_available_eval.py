from __future__ import annotations

from boasan.metadata import write_json
from boasan.source_available_eval import build_source_available_summary, render_source_available_md


def test_build_source_available_summary_compares_source_and_binary_baselines(tmp_path):
    true_dir = tmp_path / "true"
    cve_dir = tmp_path / "cve"
    true_dir.mkdir()
    cve_dir.mkdir()

    write_json(
        true_dir / "experiment_summary.json",
        {
            "case_count": 4,
            "bug_count": 2,
            "negative_count": 2,
            "asan": {
                "true_positive": 0,
                "false_negative": 2,
                "false_positive": 0,
                "true_negative": 2,
                "recall": 0.0,
                "false_positive_rate": 0.0,
            },
            "source_oracle": {
                "true_positive": 2,
                "false_negative": 0,
                "false_positive": 0,
                "true_negative": 2,
                "recall": 1.0,
                "false_positive_rate": 0.0,
            },
            "boasan_trap_patch": {
                "true_positive": 2,
                "false_negative": 0,
                "false_positive": 0,
                "true_negative": 2,
                "recall": 1.0,
                "false_positive_rate": 0.0,
            },
            "total_trap_patches": 2,
        },
    )
    write_json(
        true_dir / "experiment_results.json",
        [
            {"source_oracle_status": "boasan_reported", "inserted_source_checks": 1},
            {"source_oracle_status": "boasan_reported", "inserted_source_checks": 2},
            {"source_oracle_status": "runtime_clean", "inserted_source_checks": 1},
            {"source_oracle_status": "runtime_clean", "inserted_source_checks": 1},
        ],
    )
    write_json(
        cve_dir / "cve_summary.json",
        {
            "case_count": 2,
            "bug_count": 1,
            "negative_count": 1,
            "total_fatal_checks": 3,
            "asan": {
                "true_positive": 0,
                "false_negative": 1,
                "false_positive": 0,
                "true_negative": 1,
                "recall": 0.0,
                "false_positive_rate": 0.0,
            },
            "source_oracle": {
                "true_positive": 1,
                "false_negative": 0,
                "false_positive": 0,
                "true_negative": 1,
                "recall": 1.0,
                "false_positive_rate": 0.0,
            },
            "boasan_preload": {
                "true_positive": 1,
                "false_negative": 0,
                "false_positive": 0,
                "true_negative": 1,
                "recall": 1.0,
                "false_positive_rate": 0.0,
            },
        },
    )
    write_json(
        cve_dir / "cve_results.json",
        [
            {
                "cve_id": "CVE-X",
                "source_oracle_status": "boasan_reported",
                "source_oracle_checks": 2,
                "boasan_preload_metadata_entries": 1,
            },
            {
                "cve_id": "CVE-X",
                "source_oracle_status": "runtime_clean",
                "source_oracle_checks": 1,
                "boasan_preload_metadata_entries": 2,
            },
        ],
    )

    summary = build_source_available_summary(true_experiment=true_dir, cve_run=cve_dir)

    assert len(summary["datasets"]) == 2
    assert len(summary["rows"]) == 6
    true_oracle = next(row for row in summary["rows"] if row["dataset"] == "true-intraobject" and row["tool"] == "Source-assisted BOASan")
    cve_binary = next(row for row in summary["rows"] if row["dataset"] == "cve-derived" and row["tool"] == "BOASan binary")
    assert true_oracle["check_count"] == 5
    assert cve_binary["binary_only"] is True
    assert cve_binary["check_count"] == 3
    assert summary["deltas"][0]["source_oracle_tp_gain_over_asan"] >= 1


def test_render_source_available_md_includes_delta_table():
    md = render_source_available_md({"claim_scope": "scope", "datasets": [], "rows": [], "deltas": []})

    assert "BOASan Source-Available Comparison" in md
    assert "Runtime Comparison" in md
    assert "Deltas" in md
