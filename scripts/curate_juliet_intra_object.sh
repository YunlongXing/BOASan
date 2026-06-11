#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "usage: $0 <extracted-juliet-root> [out-dir]" >&2
  exit 2
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
JULIET_ROOT="$1"
OUT_DIR="${2:-$ROOT_DIR/datasets/juliet-intra-object}"

export PYTHONPATH="$ROOT_DIR:${PYTHONPATH:-}"
python3 -m boasan.cli curate-juliet \
  --root "$JULIET_ROOT" \
  --out "$OUT_DIR" \
  --copy-sources

