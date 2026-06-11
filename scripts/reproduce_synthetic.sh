#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${PYTHON:-$ROOT_DIR/.venv/bin/python}"
if [[ ! -x "$PYTHON" ]]; then
  PYTHON="python3"
fi
OUT="${1:-$ROOT_DIR/out/reproduce-synthetic}"
cd "$ROOT_DIR"
if [[ "$(uname -s)" != "Linux" || "$(uname -m)" != "x86_64" ]]; then
  echo "BOASan synthetic binary analysis requires Linux x86-64 ELF binaries." >&2
  echo "Run this script on an x86-64 Linux host or inside the artifact Docker image." >&2
  exit 1
fi
make -C tests/synthetic
PYTHONPATH="$ROOT_DIR" "$PYTHON" -m boasan.cli analyze tests/synthetic/intra_object_1 --out "$OUT/intra_object_1"
PYTHONPATH="$ROOT_DIR" "$PYTHON" -m boasan.cli report "$OUT/intra_object_1"
PYTHONPATH="$ROOT_DIR" "$PYTHON" -m boasan.cli analyze tests/synthetic/intra_object_2 --out "$OUT/intra_object_2"
PYTHONPATH="$ROOT_DIR" "$PYTHON" -m boasan.cli report "$OUT/intra_object_2"
PYTHONPATH="$ROOT_DIR" "$PYTHON" -m boasan.cli analyze tests/synthetic/no_bug_1 --out "$OUT/no_bug_1"
PYTHONPATH="$ROOT_DIR" "$PYTHON" -m boasan.cli report "$OUT/no_bug_1"
echo "synthetic reproduction output: $OUT"
