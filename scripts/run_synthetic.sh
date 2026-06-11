#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

export PYTHONPATH="$ROOT_DIR:${PYTHONPATH:-}"

"$ROOT_DIR/scripts/build_runtime.sh"
make -C "$ROOT_DIR/tests/synthetic" clean all analyze

printf '\nBOASan synthetic reports:\n'
find "$ROOT_DIR/tests/synthetic/out" -type f \( -name '*.json' -o -name '*.md' \) | sort | sed 's/^/  /'
