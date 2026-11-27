#!/usr/bin/env python3
"""Run EffectiveSan on the C++ cases used for the ASan padding matrix."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from pathlib import Path

from run_asan_field_padding_matrix import MODES, SIZES


BOUNDS_RE = re.compile(r"#bounds errors\s*=\s*(\d+)")
TYPE_RE = re.compile(r"#type errors\s*=\s*(\d+)")


def run(command: list[str], env: dict[str, str]) -> dict:
    try:
        process = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=30, env=env, check=False)
        return {"returncode": process.returncode, "stdout": process.stdout[-5000:], "stderr": process.stderr[-10000:], "timed_out": False}
    except subprocess.TimeoutExpired as error:
        return {"returncode": None, "stdout": "", "stderr": str(error), "timed_out": True}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--cxx", type=Path, required=True)
    parser.add_argument("--compat-lib", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["LD_LIBRARY_PATH"] = str(args.compat_lib) + (":" + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else "")
    rows = []
    for mode, name in MODES.items():
        for size in SIZES:
            case = f"{name}_{size}"
            binary = args.out / case
            flags = ["-nostdinc++", "-O2", "-g", "-fsanitize=effective", "-fno-pie", "-Wl,-no-pie"]
            build = run([str(args.cxx), *flags, f"-DMODE={mode}", f"-DHEADER_SIZE={size}", str(args.source), "-o", str(binary)], env)
            row = {"case": case, "mode": name, "size": size, "flags": flags, "build": build}
            if build["returncode"] == 0:
                for expected_bug, count in ((False, size), (True, size + 4)):
                    execution = run([str(binary), str(count)], env)
                    errors = BOUNDS_RE.findall(execution["stderr"])
                    types = TYPE_RE.findall(execution["stderr"])
                    row["positive" if expected_bug else "negative"] = {
                        "expected_bug": expected_bug,
                        "count": count,
                        "run": execution,
                        "bounds_errors": int(errors[-1]) if errors else None,
                        "type_errors": int(types[-1]) if types else None,
                        "subobject_marker": "SUBOBJECT BOUNDS ERROR" in execution["stderr"],
                    }
            rows.append(row)
            print(f"{case}: build={build['returncode']} positive={row.get('positive', {}).get('bounds_errors')} negative={row.get('negative', {}).get('bounds_errors')}", flush=True)
    summary = {"source": str(args.source), "compiler": str(args.cxx), "rows": rows}
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
