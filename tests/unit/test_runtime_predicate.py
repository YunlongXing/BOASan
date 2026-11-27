from __future__ import annotations

import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="runtime predicate smoke uses Linux dynamic linking")
def test_runtime_field_predicate_uses_overflow_safe_containment(tmp_path):
    if shutil.which("cc") is None:
        pytest.skip("cc is unavailable")

    repo = Path(__file__).resolve().parents[2]
    runtime_dir = repo / "runtime"
    runtime_so = tmp_path / "libboasan_rt.so"
    test_c = tmp_path / "predicate_test.c"
    test_bin = tmp_path / "predicate_test"

    test_c.write_text(
        textwrap.dedent(
            r"""
            #include "boasan_rt.h"

            #include <stdint.h>
            #include <stdio.h>
            #include <string.h>

            int main(int argc, char **argv) {
                unsigned char object[64] = {0};
                void *base = (void *)(object + 16);
                const char *mode = argc > 1 ? argv[1] : "fit";

                if (strcmp(mode, "whole_object_fill") == 0) {
                    boasan_field_t field = {0, 8, 3, 99};
                    boasan_register_object(object, sizeof(object), &field, 1);
                    void *(*volatile fill)(void *, int, size_t) = memset;
                    fill(object, 0, sizeof(object));
                    boasan_unregister_object(object);
                    return 0;
                }

                if (strcmp(mode, "lookup_miss") == 0) {
                    boasan_check_field_lookup(0, 8, object, 1, 1, "missing registration");
                    return 0;
                }

                if (strcmp(mode, "fit") == 0) {
                    boasan_check_field(base, 32, 8, 8, object + 24, 8, 1, "fit");
                    return 0;
                }
                if (strcmp(mode, "zero_end") == 0) {
                    boasan_check_field(base, 32, 8, 8, object + 32, 0, 1, "zero_end");
                    return 0;
                }
                if (strcmp(mode, "cross") == 0) {
                    boasan_check_field(base, 32, 8, 8, object + 31, 2, 1, "cross");
                    return 0;
                }
                if (strcmp(mode, "huge") == 0) {
                    boasan_check_field(base, 32, 8, 8, object + 24, UINT64_MAX, 1, "huge");
                    return 0;
                }
                if (strcmp(mode, "unrepresentable_object") == 0) {
                    uintptr_t near_top = UINTPTR_MAX - 4u;
                    boasan_check_field((void *)near_top, 8, 0, 4, (void *)near_top, 1, 1, "unrepresentable");
                    return 0;
                }
                fprintf(stderr, "unknown mode\n");
                return 2;
            }
            """
        ),
        encoding="utf-8",
    )

    subprocess.run(
        [
            "cc",
            "-shared",
            "-fPIC",
            "-pthread",
            "-I",
            str(runtime_dir),
            "-o",
            str(runtime_so),
            str(runtime_dir / "boasan_rt.c"),
            "-ldl",
        ],
        check=True,
    )
    subprocess.run(
        [
            "cc",
            "-I",
            str(runtime_dir),
            str(test_c),
            "-L",
            str(tmp_path),
            "-lboasan_rt",
            f"-Wl,-rpath,{tmp_path}",
            "-o",
            str(test_bin),
        ],
        check=True,
    )

    env = os.environ.copy()
    env["BOASAN_OPTIONS"] = "halt_on_error=0:stats=1"
    env["BOASAN_STATS"] = "1"

    def run(mode: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(test_bin), mode],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            check=False,
            timeout=15,
        )

    completed = run("lookup_miss")
    assert completed.returncode == 0
    assert "BOASan: intra-object overflow" not in completed.stdout
    assert "lookup_misses=1" in completed.stdout
    completed = run("whole_object_fill")
    assert completed.returncode == 0
    assert "BOASan: intra-object overflow" not in completed.stdout
    assert "whole_object_fills=1" in completed.stdout

    for mode in ("fit", "zero_end"):
        completed = run(mode)
        assert completed.returncode == 0
        assert "BOASan: intra-object overflow" not in completed.stdout
        assert "BOASan: stats field_checks=1 field_reports=0" in completed.stdout

    for mode in ("cross", "huge", "unrepresentable_object"):
        completed = run(mode)
        assert completed.returncode == 0
        assert "BOASan: intra-object overflow" in completed.stdout
        assert "BOASan: stats field_checks=1 field_reports=1" in completed.stdout
