#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${PYTHON:-$ROOT_DIR/.venv/bin/python}"
if [[ ! -x "$PYTHON" ]]; then
  PYTHON="python3"
fi
OUT_ROOT="${1:-$ROOT_DIR/out/reproduce-e9patch-v7}"
MATRIX_ROOT="$OUT_ROOT/exact-replay-matrix-full-v2"
E9_OUT="$OUT_ROOT/e9patch-backend-matrix-v7"
DIAG_OUT="$OUT_ROOT/e9patch-diagnosis-v7"
ROOT_CAUSES_OUT="$OUT_ROOT/e9patch-root-causes-v7"
PRIORITY_OUT="$OUT_ROOT/e9patch-miss-priorities-v7"
cd "$ROOT_DIR"
PYTHONPATH="$ROOT_DIR" "$PYTHON" scripts/run_exact_replay_matrix.py \
  --out "$MATRIX_ROOT" \
  --opt O0 --opt O1 --opt O2 \
  --pie both \
  --stripped both \
  --jobs "${BOASAN_JOBS:-2}" \
  --timeout "${BOASAN_TIMEOUT:-240}"
bash scripts/run_e9patch_backend_matrix.sh \
  "$MATRIX_ROOT/runs" \
  "$E9_OUT"
PYTHONPATH="$ROOT_DIR" "$PYTHON" -m boasan.cli e9-diagnose \
  --matrix-dir "$E9_OUT" \
  --out "$DIAG_OUT"
PYTHONPATH="$ROOT_DIR" "$PYTHON" scripts/export_e9patch_root_causes.py \
  --diagnosis "$DIAG_OUT" \
  --out "$ROOT_CAUSES_OUT"
PYTHONPATH="$ROOT_DIR" "$PYTHON" scripts/prioritize_e9patch_misses.py \
  --root-causes "$ROOT_CAUSES_OUT" \
  --out "$PRIORITY_OUT"
cat "$E9_OUT/e9patch_backend_matrix_summary.md"
echo "E9Patch v7 reproduction output: $OUT_ROOT"
