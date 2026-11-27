#!/usr/bin/env python3
"""Paired C++ comparison of ordinary ASan and ASan field padding."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path


MODES = {0: "indexed_store", 1: "memcpy", 2: "memset", 3: "memmove"}
SIZES = (16, 32)


def run(command: list[str], timeout: int = 30) -> dict:
    try:
        result = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=timeout, check=False)
        return {"returncode": result.returncode, "stdout": result.stdout[-5000:], "stderr": result.stderr[-10000:], "timed_out": False}
    except subprocess.TimeoutExpired as error:
        return {"returncode": None, "stdout": "", "stderr": str(error), "timed_out": True}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--cxx", default="clang++")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    rows = []
    for padding in (False, True):
        for mode, name in MODES.items():
            for size in SIZES:
                case = f"{name}_{size}"
                binary = args.out / f"{case}_{'padding' if padding else 'default'}"
                flags = ["-O1", "-g", "-fsanitize=address", "-fno-omit-frame-pointer"]
                if padding:
                    flags.append("-fsanitize-address-field-padding=2")
                build = run([args.cxx, *flags, f"-DMODE={mode}", f"-DHEADER_SIZE={size}", str(args.source), "-o", str(binary)])
                row = {"case": case, "mode": name, "size": size, "field_padding": padding, "flags": flags, "build": build}
                if build["returncode"] == 0:
                    for expected_bug, count in ((False, size), (True, size + 4)):
                        execution = run([str(binary), str(count)])
                        row["positive" if expected_bug else "negative"] = {
                            "expected_bug": expected_bug,
                            "count": count,
                            "run": execution,
                            "asan_report": "ERROR: AddressSanitizer:" in execution["stderr"],
                            "intra_object_report": "intra-object-overflow" in execution["stderr"],
                        }
                rows.append(row)
                print(f"{case} padding={padding}: build={build['returncode']} positive={row.get('positive', {}).get('intra_object_report')} negative={row.get('negative', {}).get('asan_report')}", flush=True)
    summary = {"source": str(args.source), "compiler": args.cxx, "rows": rows}
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
