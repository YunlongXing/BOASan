#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-$ROOT/out/evaluation-expansion-v1}"

cd "$ROOT"
python3 -m boasan.cli evaluation-expansion \
  --write-hard-negative \
  --hard-negative-out "$ROOT/datasets/hard_negative" \
  --out "$OUT"

echo "wrote evaluation expansion artifacts to $OUT"
