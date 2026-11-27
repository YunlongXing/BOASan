#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORPUS_ROOT="${1:-/usr/bin}"
OUT="${2:-$ROOT/out/public-binary-scale-v1}"
LIMIT="${LIMIT:-50}"
TIMEOUT="${TIMEOUT:-180}"

cd "$ROOT"
python3 -m boasan.cli analysis-cost \
  --root "$CORPUS_ROOT" \
  --out "$OUT" \
  --limit "$LIMIT" \
  --timeout "$TIMEOUT"
