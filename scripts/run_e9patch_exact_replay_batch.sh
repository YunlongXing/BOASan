#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${PYTHON:-$ROOT_DIR/.venv-boasan/bin/python}"
if [[ ! -x "$PYTHON" ]]; then
  PYTHON="python3"
fi

if [[ $# -lt 2 ]]; then
  cat >&2 <<'USAGE'
Usage:
  scripts/run_e9patch_exact_replay_batch.sh <runs_root> <out_dir> [--include-bulk] [--only token]...

Example:
  scripts/run_e9patch_exact_replay_batch.sh \
    /home/dragon/boasan_remote_test/exact-replay-matrix-full-v2/runs/o0_nopie_unstripped \
    /home/dragon/boasan_remote_test/e9patch-exact-batch-o0-indexed \
    --only cve_2022_3628 --only cve_2015_1359
USAGE
  exit 2
fi

RUNS_ROOT="$1"
OUT_DIR="$2"
shift 2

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

ARGS=(
  -m boasan.cli e9-exact-batch
  --runs-root "$RUNS_ROOT"
  --out "$OUT_DIR"
  --e9tool "$E9TOOL"
  --e9-option -100
  --force
)
if [[ -n "$E9COMPILE" ]]; then
  ARGS+=(--e9compile "$E9COMPILE")
fi
if [[ -n "$E9STDLIB" ]]; then
  ARGS+=(--e9-stdlib "$E9STDLIB")
fi
ARGS+=("$@")

cd "$ROOT_DIR"
PYTHONPATH="$ROOT_DIR" "$PYTHON" "${ARGS[@]}"
