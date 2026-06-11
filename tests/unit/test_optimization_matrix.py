from __future__ import annotations

import subprocess

from boasan.optimization_matrix import MatrixConfig, _write_cc_wrapper, build_matrix_configs, render_matrix_md


def test_build_matrix_configs_defaults_are_small_but_cover_key_modes():
    configs = build_matrix_configs()

    names = {config.name for config in configs}
    assert "o0_nopie_unstripped" in names
    assert "o2_pie_stripped" in names
    assert len(configs) == 5


def test_build_matrix_configs_explicit_cross_product():
    configs = build_matrix_configs(opts=["O0", "-O2"], pie_values=[False, True], stripped_values=[True])

    assert {config.name for config in configs} == {
        "o0_nopie_stripped",
        "o0_pie_stripped",
        "o2_nopie_stripped",
        "o2_pie_stripped",
    }


def test_cc_wrapper_appends_flags(tmp_path):
    wrapper = _write_cc_wrapper(tmp_path / "cc.sh", "/bin/echo", MatrixConfig("O2", True, True).extra_flags)

    completed = subprocess.run([str(wrapper), "hello"], stdout=subprocess.PIPE, text=True, check=False)

    assert "hello" in completed.stdout
    assert "-O2" in completed.stdout
    assert "-fPIE" in completed.stdout
    assert "-s" in completed.stdout


def test_cc_wrapper_does_not_append_matrix_flags_to_shared_runtime_build(tmp_path):
    wrapper = _write_cc_wrapper(tmp_path / "cc.sh", "/bin/echo", MatrixConfig("O2", True, True).extra_flags)

    completed = subprocess.run([str(wrapper), "-shared", "runtime.c"], stdout=subprocess.PIPE, text=True, check=False)

    assert "-shared" in completed.stdout
    assert "runtime.c" in completed.stdout
    tokens = completed.stdout.split()
    assert "-fPIE" not in tokens
    assert "-s" not in tokens


def test_render_matrix_md():
    md = render_matrix_md({"configs": [{"name": "o2", "opt": "O2", "pie": False, "stripped": True, "extra_flags": ["-O2"]}], "rows": []})

    assert "BOASan Optimization Matrix" in md
    assert "o2" in md
