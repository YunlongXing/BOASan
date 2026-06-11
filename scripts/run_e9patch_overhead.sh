#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-out/e9patch-overhead}"
ITERATIONS="${2:-200000}"
REPETITIONS="${3:-5}"
PYTHON="${PYTHON:-$ROOT_DIR/.venv-boasan/bin/python}"
if [[ ! -x "$PYTHON" ]]; then
  PYTHON="python3"
fi

E9TOOL="${E9TOOL:-$ROOT_DIR/.tools/bin/e9tool}"
if [[ ! -x "$E9TOOL" ]]; then
  E9TOOL="${E9TOOL_FALLBACK:-e9tool}"
fi
E9COMPILE="${E9COMPILE:-}"
if [[ -z "$E9COMPILE" && -x "$ROOT_DIR/.tools/e9patch/e9compile.sh" ]]; then
  E9COMPILE="$ROOT_DIR/.tools/e9patch/e9compile.sh"
fi
E9STDLIB="${E9STDLIB:-}"
if [[ -z "$E9STDLIB" && -f "$ROOT_DIR/.tools/e9patch/examples/stdlib.c" ]]; then
  E9STDLIB="$ROOT_DIR/.tools/e9patch/examples/stdlib.c"
fi

SRC="$ROOT_DIR/tests/synthetic/e9_overhead_loop.c"
BUILD="$OUT_DIR/build"
ANALYSIS="$OUT_DIR/analysis"
RUNTIME="$ROOT_DIR/build/runtime/libboasan_rt.so"
mkdir -p "$BUILD" "$ANALYSIS"

gcc -O0 -g -fno-pie -no-pie -fno-stack-protector \
  -fno-builtin-malloc -fno-builtin-free \
  "$SRC" -o "$BUILD/native"

PYTHONPATH="$ROOT_DIR" "$PYTHON" -m boasan.cli analyze "$BUILD/native" --out "$ANALYSIS" --no-analysis-budget >/dev/null

PYTHONPATH="$ROOT_DIR" "$PYTHON" -m boasan.cli trap-patch \
  --binary "$BUILD/native" \
  --analysis-dir "$ANALYSIS" \
  --out "$BUILD/trap" \
  --metadata "$OUT_DIR/boasan_trap.meta" >/dev/null

E9_ARGS=(
  -m boasan.cli e9-call-patch
  --binary "$BUILD/native"
  --analysis-dir "$ANALYSIS"
  --out "$BUILD/e9call"
  --rules-out "$OUT_DIR/e9patch_call_rules.json"
  --helper-out "$OUT_DIR/boasan_e9_checks.c"
  --e9tool "$E9TOOL"
  --e9-option -100
)
if [[ -n "$E9COMPILE" ]]; then
  E9_ARGS+=(--e9compile "$E9COMPILE")
fi
if [[ -n "$E9STDLIB" ]]; then
  E9_ARGS+=(--e9-stdlib "$E9STDLIB")
fi
PYTHONPATH="$ROOT_DIR" "$PYTHON" "${E9_ARGS[@]}" >/dev/null

PYTHONPATH="$ROOT_DIR" "$PYTHON" - "$OUT_DIR" "$ITERATIONS" "$REPETITIONS" "$RUNTIME" <<'PY'
from __future__ import annotations

import json
import os
import re
import statistics
import subprocess
import sys
from pathlib import Path

out = Path(sys.argv[1])
iterations = sys.argv[2]
repetitions = int(sys.argv[3])
runtime = sys.argv[4]
build = out / "build"
elapsed_re = re.compile(r"elapsed_ns=(\d+)")

def run_one(label: str, argv: list[str], env: dict[str, str] | None = None) -> dict[str, object]:
    times = []
    logs = []
    for _ in range(repetitions):
        completed = subprocess.run(argv, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, check=False)
        logs.append(completed.stdout)
        match = elapsed_re.search(completed.stdout)
        if completed.returncode != 0 or match is None:
            return {"label": label, "ok": False, "returncode": completed.returncode, "log": completed.stdout}
        times.append(int(match.group(1)))
    return {
        "label": label,
        "ok": True,
        "times_ns": times,
        "median_ns": statistics.median(times),
        "mean_ns": statistics.mean(times),
        "min_ns": min(times),
        "max_ns": max(times),
        "last_log": logs[-1] if logs else "",
    }

native = run_one("native", [str(build / "native"), iterations])
e9 = run_one("e9_call_helper", [str(build / "e9call"), iterations])
trap_env = os.environ.copy()
trap_env["LD_PRELOAD"] = runtime
trap_env["BOASAN_TRAP_METADATA"] = str(out / "boasan_trap.meta")
trap = run_one("sigtrap_backend", [str(build / "trap"), iterations], env=trap_env)

rows = [native, e9, trap]
native_median = native.get("median_ns") if native.get("ok") else None
for row in rows:
    if native_median and row.get("ok"):
        row["ratio_to_native"] = float(row["median_ns"]) / float(native_median)

summary = {
    "iterations": int(iterations),
    "repetitions": repetitions,
    "rows": rows,
}
(out / "e9patch_overhead_summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
lines = [
    "# E9Patch Overhead Microbenchmark",
    "",
    f"- Iterations: `{iterations}`",
    f"- Repetitions: `{repetitions}`",
    "",
    "| Mode | Median ns | Mean ns | Ratio | OK |",
    "| --- | ---: | ---: | ---: | --- |",
]
for row in rows:
    lines.append(
        "| {label} | {median} | {mean} | {ratio} | {ok} |".format(
            label=row["label"],
            median=row.get("median_ns", ""),
            mean=f"{row.get('mean_ns', ''):.0f}" if row.get("ok") else "",
            ratio=f"{row.get('ratio_to_native', 0):.2f}x" if row.get("ok") and row.get("ratio_to_native") is not None else "",
            ok="yes" if row.get("ok") else "no",
        )
    )
(out / "e9patch_overhead_summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
print(json.dumps(summary, indent=2, sort_keys=True))
PY
