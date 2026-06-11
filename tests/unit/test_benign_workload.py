from pathlib import Path

from boasan.benign_workload import default_workloads


def test_system_workload_generates_requested_unique_cases(tmp_path):
    specs = default_workloads(tmp_path, suite="system", target_count=500)

    assert len(specs) == 500
    assert len({(spec.executable, tuple(spec.args), spec.stdin) for spec in specs}) == 500
    assert any(spec.executable == "grep" for spec in specs)
    assert any(spec.executable == "printf" for spec in specs)


def test_small_workload_remains_twenty_cases(tmp_path):
    specs = default_workloads(tmp_path, suite="small")

    assert len(specs) == 20
    assert Path(tmp_path / "sample.txt").exists()


def test_apps_workload_generates_application_commands(tmp_path):
    specs = default_workloads(tmp_path, suite="apps", target_count=80)

    assert len(specs) == 80
    assert len({(spec.executable, tuple(spec.args), spec.stdin) for spec in specs}) == 80
    assert any(spec.executable == "git" for spec in specs)
    assert any(spec.executable == "tar" for spec in specs)
    assert any(spec.executable == "openssl" for spec in specs)
    assert Path(tmp_path / "apps" / "bundle.tar").exists()


def test_standard_workload_generates_coreutils_and_binutils_commands(tmp_path):
    specs = default_workloads(tmp_path, suite="standard", target_count=800)

    assert len(specs) == 800
    assert len({(spec.executable, tuple(spec.args), spec.stdin) for spec in specs}) == 800
    assert any(spec.executable == "grep" for spec in specs)
    assert any(spec.executable == "readelf" for spec in specs)
    assert any(spec.executable == "sha256sum" for spec in specs)
