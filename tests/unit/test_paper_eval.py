from __future__ import annotations

from boasan.metadata import write_json
from boasan.paper_eval import build_paper_eval_summary, render_paper_eval_md


def test_build_paper_eval_summary_aggregates_accuracy_and_readiness(tmp_path):
    true_dir = tmp_path / "true"
    cve_dir = tmp_path / "cve"
    benign_dir = tmp_path / "benign"
    true_dir.mkdir()
    cve_dir.mkdir()
    benign_dir.mkdir()

    write_json(
        true_dir / "experiment_summary.json",
        {
            "boasan_preload": {
                "true_positive": 5,
                "false_negative": 1,
                "false_positive": 0,
                "true_negative": 6,
                "recall": 5 / 6,
                "false_positive_rate": 0.0,
            },
            "boasan_trap_patch": {
                "true_positive": 6,
                "false_negative": 0,
                "false_positive": 0,
                "true_negative": 6,
                "recall": 1.0,
                "false_positive_rate": 0.0,
            },
            "source_oracle": {
                "true_positive": 6,
                "false_negative": 0,
                "false_positive": 0,
                "true_negative": 6,
                "recall": 1.0,
                "false_positive_rate": 0.0,
            },
            "by_pattern": {
                "boasan_preload": {"indexed": {"true_positive": 0, "false_negative": 1, "false_positive": 0, "true_negative": 1, "recall": 0.0}},
                "boasan_trap_patch": {"indexed": {"true_positive": 1, "false_negative": 0, "false_positive": 0, "true_negative": 1, "recall": 1.0}},
            },
            "total_trap_patches": 2,
        },
    )
    write_json(
        cve_dir / "cve_summary.json",
        {
            "boasan_preload": {
                "true_positive": 2,
                "false_negative": 0,
                "false_positive": 0,
                "true_negative": 2,
                "recall": 1.0,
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
        },
    )
    write_json(
        cve_dir / "cve_results.json",
        [
            {
                "id": "a",
                "cve_id": "CVE-A",
                "mode": "derived_harness",
                "expected_bug": True,
                "boasan_preload_metadata_source": "binary_analysis",
            },
            {
                "id": "b",
                "cve_id": "CVE-A",
                "mode": "negative_control",
                "expected_bug": False,
                "boasan_preload_metadata_source": "manifest_fields",
            },
        ],
    )
    write_json(
        benign_dir / "batch_summary.json",
        {
            "inventory_count": 10,
            "analyzed_count": 10,
            "cases_with_fatal_checks": 1,
            "total_fatal_checks": 3,
            "degraded_count": 2,
            "nondegraded_analyzed_count": 8,
            "nondegraded_cases_with_fatal_checks": 0,
            "nondegraded_fatal_check_case_rate": 0.0,
            "nondegraded_total_fatal_checks": 0,
        },
    )
    exact_dir = tmp_path / "exact"
    exact_dir.mkdir()
    write_json(
        exact_dir / "exact_replay_summary.json",
        {
            "case_count": 2,
            "unique_cve_count": 1,
            "boasan": {
                "true_positive": 1,
                "false_negative": 0,
                "false_positive": 0,
                "true_negative": 1,
                "recall": 1.0,
                "false_positive_rate": 0.0,
            },
        },
    )

    summary = build_paper_eval_summary(
        true_experiment=true_dir,
        cve_run=cve_dir,
        benign_batch=benign_dir,
        exact_cve_replay=exact_dir,
    )

    assert summary["cve_reproducibility"]["unique_cve_count"] == 1
    assert summary["cve_reproducibility"]["external_exact_replay_case_count"] == 2
    assert summary["false_positive"]["aggregate_runtime"]["true_positive"] == 10
    assert summary["false_positive"]["aggregate_runtime"]["false_positive"] == 0
    assert summary["false_positive"]["benign_static_proxy"]["fatal_check_case_rate"] == 0.1
    assert summary["false_positive"]["benign_static_proxy"]["nondegraded_fatal_check_case_rate"] == 0.0
    assert summary["failure_taxonomy"]["cve_metadata_sources"] == {"binary_analysis": 1, "manifest_fields": 1}
    assert summary["paper_tables"]["accuracy"][-1]["dataset"] == "exact-cve-replay"
    assert summary["ablation"]["trap_incremental_true_positives"] == 1
    assert summary["paper_readiness"]["has_exact_cve_replay"] is True


def test_render_paper_eval_md_handles_empty_summary():
    md = render_paper_eval_md({"paper_readiness": {}})

    assert "BOASan Paper Evaluation Pack" in md
    assert "CVE Reproducibility" in md
