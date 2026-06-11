from __future__ import annotations

from boasan.cve_corpus import load_cve_manifest, write_seed_cve_corpus


def test_write_seed_cve_corpus(tmp_path):
    manifest = write_seed_cve_corpus(tmp_path)

    manifest_path = tmp_path / "manifest.yaml"
    assert manifest_path.exists()
    assert (tmp_path / "README.md").exists()
    assert len(manifest["cases"]) >= 20
    assert all((tmp_path / case["source"]).exists() for case in manifest["cases"])


def test_load_cve_manifest_seed_cases(tmp_path):
    write_seed_cve_corpus(tmp_path)

    _root, manifest, cases = load_cve_manifest(tmp_path / "manifest.yaml")

    assert manifest["name"] == "boasan-cve-seed-corpus"
    assert {case.cve_id for case in cases} >= {
        "CVE-2015-1359",
        "CVE-2022-3602",
        "CVE-2022-3628",
        "CVE-2022-3786",
        "CVE-2023-26072",
        "CVE-2023-26073",
        "CVE-2023-26074",
        "CVE-2023-26075",
        "CVE-2023-26076",
        "CVE-2023-49287",
    }
    assert sum(1 for case in cases if case.expected_bug) == 10
    assert sum(1 for case in cases if not case.expected_bug) == 10
    assert all(case.intra_object_ground_truth for case in cases)
    assert all(case.fields for case in cases)
