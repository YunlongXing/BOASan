from __future__ import annotations

from boasan.exact_replay import summarize_exact_replay, write_exact_replay_template
from boasan.metadata import write_json


def test_exact_replay_summary_counts_only_verified_exact_cases(tmp_path):
    manifest = tmp_path / "manifest.json"
    write_json(
        manifest,
        {
            "name": "exact",
            "cases": [
                {
                    "id": "bug",
                    "cve_id": "CVE-X",
                    "project": "demo",
                    "mode": "exact_repro",
                    "expected_bug": True,
                    "verified": True,
                    "outcomes": {
                        "asan": {"status": "clean", "reported": False},
                        "boasan": {"status": "reported", "reported": True},
                    },
                },
                {
                    "id": "planned",
                    "cve_id": "CVE-Y",
                    "project": "demo",
                    "mode": "exact_repro",
                    "expected_bug": True,
                    "verified": False,
                    "outcomes": {"boasan": {"status": "not_run", "reported": False}},
                },
            ],
        },
    )

    summary = summarize_exact_replay(manifest)

    assert summary["case_count"] == 1
    assert summary["planned_or_unverified_count"] == 1
    assert summary["unique_cve_count"] == 1
    assert summary["boasan"]["true_positive"] == 1
    assert summary["asan"]["false_negative"] == 1


def test_exact_replay_template_writes_manifest(tmp_path):
    manifest = write_exact_replay_template(tmp_path)

    assert manifest["cases"][0]["mode"] == "exact_repro"
    assert (tmp_path / "exact_replay_manifest.json").exists()
