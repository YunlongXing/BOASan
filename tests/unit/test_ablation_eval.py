from __future__ import annotations

from boasan.ablation_eval import build_ablation_summary, render_ablation_md
from boasan.metadata import write_json


def test_build_ablation_summary_from_existing_outputs(tmp_path):
    true_dir = tmp_path / "true"
    cve_dir = tmp_path / "cve"
    benign_dir = tmp_path / "benign"
    true_dir.mkdir()
    cve_dir.mkdir()
    benign_dir.mkdir()

    write_json(
        true_dir / "experiment_summary.json",
        {
            "asan": {"true_positive": 0, "false_negative": 2, "false_positive": 0, "true_negative": 2, "recall": 0.0, "false_positive_rate": 0.0},
            "boasan_preload": {"true_positive": 1, "false_negative": 1, "false_positive": 0, "true_negative": 2, "recall": 0.5, "false_positive_rate": 0.0},
            "boasan_trap_patch": {"true_positive": 2, "false_negative": 0, "false_positive": 0, "true_negative": 2, "recall": 1.0, "false_positive_rate": 0.0},
            "source_oracle": {"true_positive": 2, "false_negative": 0, "false_positive": 0, "true_negative": 2, "recall": 1.0, "false_positive_rate": 0.0},
            "by_pattern": {
                "boasan_preload": {
                    "bulk": {"true_positive": 1, "false_negative": 0, "false_positive": 0, "true_negative": 1, "recall": 1.0, "false_positive_rate": 0.0},
                    "indexed": {"true_positive": 0, "false_negative": 1, "false_positive": 0, "true_negative": 1, "recall": 0.0, "false_positive_rate": 0.0},
                }
            },
        },
    )
    write_json(
        cve_dir / "cve_summary.json",
        {
            "asan": {"true_positive": 0, "false_negative": 1, "false_positive": 0, "true_negative": 1, "recall": 0.0, "false_positive_rate": 0.0},
            "boasan_preload": {"true_positive": 1, "false_negative": 0, "false_positive": 0, "true_negative": 1, "recall": 1.0, "false_positive_rate": 0.0},
            "source_oracle": {"true_positive": 1, "false_negative": 0, "false_positive": 0, "true_negative": 1, "recall": 1.0, "false_positive_rate": 0.0},
        },
    )
    write_json(
        cve_dir / "cve_results.json",
        [
            {"id": "a", "boasan_preload_metadata_source": "binary_analysis"},
            {"id": "b", "boasan_preload_metadata_source": "manifest_fields"},
        ],
    )
    write_json(benign_dir / "benign_runtime_summary.json", {"executed_count": 10, "boasan_report_count": 0, "boasan_report_rate": 0.0})

    summary = build_ablation_summary(true_experiment=true_dir, cve_run=cve_dir, benign_runtime=benign_dir)

    assert summary["incremental"]["true_trap_incremental_tp_over_preload"] == 1
    assert summary["incremental"]["true_binary_gap_to_source_oracle_tp"] == 0
    assert summary["metadata_sources"]["cve_preload"] == {"binary_analysis": 1, "manifest_fields": 1}
    assert len(summary["pattern_rows"]) == 2


def test_render_ablation_md_handles_empty_summary():
    md = render_ablation_md({})

    assert "BOASan Ablation Pack" in md
    assert "Component Accuracy" in md
