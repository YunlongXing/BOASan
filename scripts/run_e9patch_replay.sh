#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${PYTHON:-$ROOT_DIR/.venv-boasan/bin/python}"
if [[ ! -x "$PYTHON" ]]; then
  PYTHON="python3"
fi

if [[ $# -lt 1 ]]; then
  cat >&2 <<'USAGE'
Usage:
  scripts/run_e9patch_replay.sh <exact_run_dir> [e9tool] [--safe args...] [--overflow args...]

Examples:
  scripts/run_e9patch_replay.sh \
    /home/dragon/boasan_remote_test/exact-replay-o1o2-full-trapfix-v2/runs/o1_nopie_unstripped/cve_2022_3628_idx16_overflow \
    /home/dragon/boasan_remote_test/boasan_loadpatch/.tools/bin/e9tool

  scripts/run_e9patch_replay.sh <exact_run_dir> <e9tool> --safe 15 --overflow 16

By default, this runs CVE-2022-3628-style replay arguments:
  safe:     15
  overflow: 16

For compatibility with older invocations, a second libboasan_rt.so argument is
accepted and ignored; the E9 call-helper backend does not require LD_PRELOAD.
USAGE
  exit 2
fi

RUN_DIR="$1"
shift

E9TOOL="${E9TOOL:-$ROOT_DIR/.tools/bin/e9tool}"
if [[ ! -x "$E9TOOL" ]]; then
  E9TOOL="${E9TOOL_FALLBACK:-e9tool}"
fi

if [[ $# -gt 0 && "$1" != --* ]]; then
  if [[ "$1" == *.so || "$(basename "$1")" == "libboasan_rt.so" ]]; then
    shift
  else
    E9TOOL="$1"
    shift
  fi
fi
if [[ $# -gt 0 && "$1" != --* ]]; then
  E9TOOL="$1"
  shift
fi

SAFE_ARGS=()
OVERFLOW_ARGS=()
SINGLE_ARGS=()
EXPLICIT_CASES=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --safe)
      EXPLICIT_CASES=1
      shift
      while [[ $# -gt 0 && "$1" != "--safe" && "$1" != "--overflow" ]]; do
        SAFE_ARGS+=("$1")
        shift
      done
      ;;
    --overflow)
      EXPLICIT_CASES=1
      shift
      while [[ $# -gt 0 && "$1" != "--safe" && "$1" != "--overflow" ]]; do
        OVERFLOW_ARGS+=("$1")
        shift
      done
      ;;
    --)
      shift
      SINGLE_ARGS=("$@")
      break
      ;;
    *)
      echo "unexpected argument: $1" >&2
      exit 2
      ;;
  esac
done

if [[ "$EXPLICIT_CASES" -eq 0 && "${#SINGLE_ARGS[@]}" -eq 0 ]]; then
  SAFE_ARGS=(15)
  OVERFLOW_ARGS=(16)
  EXPLICIT_CASES=1
fi

BINARY="$RUN_DIR/build/native"
ANALYSIS_DIR="$RUN_DIR/analysis"
OUT_DIR="$RUN_DIR/e9patch_call"
PATCHED="$OUT_DIR/native.e9call"
RULES="$OUT_DIR/e9patch_call_rules.json"
HELPER="$OUT_DIR/boasan_e9_checks.c"
SUMMARY="$OUT_DIR/e9patch_call_replay_summary.json"
RESULTS_TSV="$OUT_DIR/e9patch_call_cases.tsv"

E9COMPILE="${E9COMPILE:-}"
if [[ -z "$E9COMPILE" && -x "$ROOT_DIR/.tools/e9patch/e9compile.sh" ]]; then
  E9COMPILE="$ROOT_DIR/.tools/e9patch/e9compile.sh"
fi

E9STDLIB="${E9STDLIB:-}"
if [[ -z "$E9STDLIB" && -f "$ROOT_DIR/.tools/e9patch/examples/stdlib.c" ]]; then
  E9STDLIB="$ROOT_DIR/.tools/e9patch/examples/stdlib.c"
fi

mkdir -p "$OUT_DIR"

PATCH_ARGS=(
  -m boasan.cli e9-call-patch
  --binary "$BINARY"
  --analysis-dir "$ANALYSIS_DIR"
  --out "$PATCHED"
  --rules-out "$RULES"
  --helper-out "$HELPER"
  --e9tool "$E9TOOL"
  --e9-option -100
)
if [[ -n "$E9COMPILE" ]]; then
  PATCH_ARGS+=(--e9compile "$E9COMPILE")
fi
if [[ -n "$E9STDLIB" ]]; then
  PATCH_ARGS+=(--e9-stdlib "$E9STDLIB")
fi

PYTHONPATH="$ROOT_DIR" "$PYTHON" "${PATCH_ARGS[@]}"

: >"$RESULTS_TSV"

run_case() {
  local label="$1"
  shift
  local log="$OUT_DIR/${label}.log"
  local rc_file="$OUT_DIR/${label}.rc"

  local status
  status="$("$PYTHON" - "$PATCHED" "$log" -- "$@" <<'PY'
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

binary = sys.argv[1]
log_path = Path(sys.argv[2])
args = sys.argv[4:]
with log_path.open("wb") as log:
    completed = subprocess.run([binary, *args], stdout=log, stderr=subprocess.STDOUT, check=False)
returncode = completed.returncode
if returncode < 0:
    returncode = 128 + (-returncode)
print(returncode)
PY
)"

  printf '%s\n' "$status" >"$rc_file"
  printf '%s\t%s\t%s\t' "$label" "$status" "$log" >>"$RESULTS_TSV"
  printf '%q ' "$@" >>"$RESULTS_TSV"
  printf '\n' >>"$RESULTS_TSV"
}

if [[ "${#SINGLE_ARGS[@]}" -gt 0 ]]; then
  run_case single "${SINGLE_ARGS[@]}"
else
  run_case safe "${SAFE_ARGS[@]}"
  run_case overflow "${OVERFLOW_ARGS[@]}"
fi

PYTHONPATH="$ROOT_DIR" "$PYTHON" - "$SUMMARY" "$RUN_DIR" "$PATCHED" "$RESULTS_TSV" <<'PY'
from __future__ import annotations

import json
import sys
from pathlib import Path

summary_path, run_dir, patched, results_tsv = map(Path, sys.argv[1:])
manifest_path = patched.parent / "e9patch_call_manifest.json"
manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}

cases = []
for line in results_tsv.read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue
    label, rc_text, log_path, args = (line.split("\t", 3) + [""])[:4]
    log = Path(log_path).read_text(encoding="utf-8", errors="replace")
    cases.append(
        {
            "label": label,
            "args": args.strip(),
            "returncode": int(rc_text),
            "boasan_reported": "BOASan: intra-object overflow" in log,
            "log": log_path,
        }
    )

summary = {
    "run_dir": str(run_dir),
    "patched_binary": str(patched),
    "manifest": str(manifest_path),
    "check_count": manifest.get("check_count"),
    "compiled": (manifest.get("compile_result") or {}).get("compiled"),
    "applied": (manifest.get("apply_result") or {}).get("applied"),
    "e9_returncode": (manifest.get("apply_result") or {}).get("returncode"),
    "cases": cases,
}
for case in cases:
    prefix = case["label"]
    summary[f"{prefix}_boasan_reported"] = case["boasan_reported"]
    summary[f"{prefix}_returncode"] = case["returncode"]

summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps(summary, indent=2, sort_keys=True))
PY
