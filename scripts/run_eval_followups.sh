#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-$ROOT/out/evaluation-followups-v1}"
PUBLIC_ROOT="${PUBLIC_ROOT:-/usr/bin}"
PUBLIC_LIMIT="${PUBLIC_LIMIT:-50}"

mkdir -p "$OUT"
cd "$ROOT"

./scripts/run_artifact_smoke.sh "$OUT/artifact-smoke"

LIMIT="$PUBLIC_LIMIT" ./scripts/run_public_binary_scale.sh \
  "$PUBLIC_ROOT" \
  "$OUT/public-binary-scale"

python3 -m boasan.cli evaluation-expansion \
  --write-hard-negative \
  --hard-negative-out "$ROOT/datasets/hard_negative" \
  --hard-negative-results "$OUT/artifact-smoke/hard_negative_results" \
  --public-binary-scale "$OUT/public-binary-scale" \
  --artifact-smoke "$OUT/artifact-smoke" \
  --out "$OUT/evaluation-expansion"
