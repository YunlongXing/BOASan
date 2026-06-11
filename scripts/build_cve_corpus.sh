#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-$ROOT/out/cve-corpus}"
DATASET_DIR="${2:-$ROOT/datasets/cve}"

cd "$ROOT"

python3 scripts/collect_cve_candidates.py --out "$DATASET_DIR"
python3 -m boasan.cli run-cve-corpus \
  --manifest "$DATASET_DIR/manifest.yaml" \
  --out "$OUT_DIR"

echo "CVE corpus output: $OUT_DIR"
