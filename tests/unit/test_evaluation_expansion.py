from __future__ import annotations

from boasan.evaluation_expansion import (
    build_evaluation_expansion_summary,
    render_evaluation_expansion_md,
    write_evaluation_expansion_outputs,
    write_hard_negative_suite,
)
from boasan.metadata import read_json, write_json


def test_write_hard_negative_suite_generates_manifest_and_sources(tmp_path):
    manifest = write_hard_negative_suite(tmp_path / "hard")

    assert manifest["case_count"] >= 40
    assert (tmp_path / "hard" / "manifest.json").exists()
    assert (tmp_path / "hard" / "README.md").exists()
    for case in manifest["cases"]:
        assert case["expected_boasan_report"] is False
        assert (tmp_path / "hard" / case["source"]).exists()


def test_build_evaluation_expansion_summary_aggregates_frozen_artifacts(tmp_path):
    root = tmp_path / "project"
    hard = tmp_path / "hard"
    hard_runtime = tmp_path / "hard-runtime"
    public_scale = tmp_path / "public-scale"
    artifact_smoke = tmp_path / "artifact-smoke"
    write_hard_negative_suite(hard)
    write_json(
        hard_runtime / "hard_negative_summary.json",
        {
            "case_count": 40,
            "compiled_count": 40,
            "analyzed_count": 40,
            "boasan_report_count": 0,
            "false_positive_count": 0,
        },
    )
    write_json(
        public_scale / "analysis_cost_summary.json",
        {
            "inventory_count": 50,
            "analyzed_count": 49,
            "failed_count": 1,
            "degraded_count": 2,
            "cases_with_instrumentation": 30,
            "cases_with_fatal_checks": 4,
            "elapsed_sec": {"median": 0.5, "p95": 2.0, "max": 3.0, "mean": 0.8},
            "max_rss_kb": {"median": 102400, "p95": 204800, "max": 307200, "mean": 122880},
        },
    )
    write_json(
        artifact_smoke / "artifact_smoke_summary.json",
        {
            "status": "pass",
            "hard_negative": {
                "case_count": 40,
                "compiled_count": 40,
                "analyzed_count": 40,
                "boasan_report_count": 0,
                "false_positive_count": 0,
            },
            "evaluation_expansion": {"real_world_analyzed": 996},
        },
    )

    write_json(
        root / "results/remote-2026-06-05/benign-usrbin-fp-1000-v1/batch_summary.json",
        {
            "inventory_count": 1000,
            "analyzed_count": 996,
            "failed_count": 4,
            "nondegraded_analyzed_count": 797,
            "degraded_count": 199,
            "cases_with_instrumentation": 857,
            "cases_with_fatal_checks": 135,
            "nondegraded_cases_with_fatal_checks": 56,
            "total_objects": 10,
            "total_fields": 20,
            "total_high_confidence_array_fields": 3,
            "total_instrumentation_points": 7,
            "total_fatal_checks": 2,
            "disasm_truncated_count": 1,
            "access_object_scope_capped_count": 2,
            "total_access_objects_skipped": 5,
        },
    )
    write_json(
        root / "results/remote-2026-06-10/standard-workload-1500-v1/benign_workload_summary.json",
        {
            "case_count": 1500,
            "executed_count": 1500,
            "unique_executable_count": 57,
            "with_metadata_count": 199,
            "boasan_report_count": 0,
            "boasan_report_rate": 0.0,
            "runtime_overhead": {"median_ratio": 1.037},
        },
    )
    write_json(
        root / "results/remote-2026-06-10/apps-workload-1000-v2/benign_workload_summary.json",
        {
            "case_count": 1000,
            "executed_count": 998,
            "unique_executable_count": 17,
            "with_metadata_count": 196,
            "boasan_report_count": 0,
            "boasan_report_rate": 0.0,
            "runtime_overhead": {"median_ratio": 1.020},
        },
    )
    write_json(
        root / "results/remote-2026-06-05/exact-replay-ablation-v1/exact_replay_ablation_summary.json",
        {
            "rows": [
                {
                    "policy": "full",
                    "boasan": {
                        "true_positive": 6,
                        "false_negative": 0,
                        "false_positive": 0,
                        "true_negative": 5,
                        "recall": 1.0,
                        "false_positive_rate": 0.0,
                    },
                    "binary_metadata_count": 11,
                }
            ]
        },
    )
    write_json(
        root / "results/remote-2026-06-11/e9patch-backend-matrix-v6-fix/e9patch_backend_matrix_summary.json",
        {"totals": {"cases": 180, "supported": 156, "patched": 156, "tp": 84, "fn": 0, "fp": 0, "tn": 72, "unsupported_pos": 12, "unsupported_neg": 12}},
    )
    write_json(
        root / "results/remote-2026-06-11/e9patch-backend-matrix-v7-helper-site-tight/e9patch_backend_matrix_summary.json",
        {"totals": {"cases": 180, "supported": 180, "patched": 180, "tp": 96, "fn": 0, "fp": 0, "tn": 84, "unsupported_pos": 0, "unsupported_neg": 0}},
    )
    write_json(
        root / "results/remote-2026-06-10/e9patch-miss-priorities-v1/e9patch_miss_priorities.json",
        {"input_failure_count": 36, "buckets": [{"title": "initial bucket", "row_count": 36, "positive_rows": 18, "negative_rows": 18, "paper_note": "initial"}]},
    )
    write_json(
        root / "results/remote-2026-06-11/e9patch-miss-priorities-v6-fix/e9patch_miss_priorities.json",
        {"input_failure_count": 24, "buckets": [{"title": "v6 bucket", "row_count": 24, "positive_rows": 12, "negative_rows": 12, "paper_note": "v6"}]},
    )
    write_json(
        root / "results/remote-2026-06-11/e9patch-miss-priorities-v7-helper-site/e9patch_miss_priorities.json",
        {"input_failure_count": 0, "buckets": []},
    )
    write_json(
        root / "results/remote-2026-06-05/optimization-matrix-full-v1/optimization_matrix_summary.json",
        {
            "rows": [
                {"dataset": "cve-derived", "tool": "boasan_preload", "opt": "O2", "true_positive": 10, "false_negative": 0, "false_positive": 0, "true_negative": 10},
                {"dataset": "cve-derived", "tool": "asan", "opt": "O2", "true_positive": 0, "false_negative": 10, "false_positive": 0, "true_negative": 10},
            ]
        },
    )
    write_json(
        root / "results/remote-2026-06-10/e9patch-case-overhead-v1/e9patch_case_overhead_summary.json",
        {"case_count": 7, "measured_count": 7, "median_ratio": 1.144, "mean_ratio": 1.626, "max_ratio": 3.982, "rows": []},
    )
    write_json(
        root / "results/remote-2026-06-07/e9patch-overhead-v1/e9patch_overhead_summary.json",
        {"rows": [{"mode": "e9_call_helper", "ratio": 4.2}]},
    )

    summary = build_evaluation_expansion_summary(
        project_root=root,
        hard_negative_dir=hard,
        hard_negative_results_dir=hard_runtime,
        public_binary_scale_dir=public_scale,
        artifact_smoke_dir=artifact_smoke,
    )

    assert summary["real_world_static_coverage"]["analyzed_binaries"] == 996
    assert summary["skipped_taxonomy"][4]["count"] == 24
    assert summary["skipped_taxonomy"][5]["count"] == 0
    assert summary["hard_negative_suite"]["case_count"] >= 40
    assert summary["hard_negative_suite"]["runtime_status"] == "executed"
    assert summary["hard_negative_suite"]["false_positive_count"] == 0
    assert summary["public_binary_scale"]["analyzed_count"] == 49
    assert summary["public_binary_scale"]["elapsed_sec"]["median"] == 0.5
    assert summary["artifact_smoke"]["status"] == "pass"
    assert summary["missed_case_taxonomy"]["initial"]["failure_count"] == 36
    assert summary["missed_case_taxonomy"]["final_v7"]["failure_count"] == 0
    assert summary["compiler_optimization_generality"][0]["recall"] == 0.0
    assert summary["compiler_optimization_generality"][1]["recall"] == 1.0
    assert summary["overhead_breakdown"]["e9_case_overhead"]["median_ratio"] == 1.144


def test_render_and_write_evaluation_expansion_outputs(tmp_path):
    summary = {
        "real_world_static_coverage": {"analyzed_binaries": 1},
        "skipped_taxonomy": [],
        "hard_negative_suite": {"case_count": 0, "artifact": None, "runtime_status": "not run"},
        "evidence_ablation_rows": [],
        "backend_ablation": {},
        "public_binary_scale": {},
        "artifact_smoke": {},
        "missed_case_taxonomy": {},
        "compiler_optimization_generality": [],
        "benign_runtime": [],
        "overhead_breakdown": {"e9_case_overhead": {}},
    }

    md = render_evaluation_expansion_md(summary)
    write_evaluation_expansion_outputs(summary, tmp_path / "out")

    assert "Real-World Static Coverage" in md
    assert "Evidence Ablation" in md
    assert (tmp_path / "out" / "evaluation_expansion_summary.md").exists()
    assert read_json(tmp_path / "out" / "evaluation_expansion_summary.json")["real_world_static_coverage"]["analyzed_binaries"] == 1
