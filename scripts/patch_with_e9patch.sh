#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ $# -lt 1 ]]; then
  cat >&2 <<'USAGE'
Usage:
  scripts/patch_with_e9patch.sh <binary> [analysis_dir] [patched_binary] [extra e9tool options...]

Defaults:
  analysis_dir    out/
  patched_binary  out/boasan_e9_call

This uses the minimal E9Patch call-helper backend. It compiles the generated
helper with e9compile.sh, applies address-specific e9tool rules, and writes a
patched executable. The helper currently supports selected heap/indexed field
checks with concrete object and field sizes.
USAGE
  exit 2
fi

BINARY="$1"
shift
ANALYSIS_DIR="${1:-out}"
if [[ $# -gt 0 ]]; then
  shift
fi
PATCHED_BINARY="${1:-out/boasan_e9_call}"
if [[ $# -gt 0 ]]; then
  shift
fi
E9TOOL="${E9TOOL:-$ROOT_DIR/.tools/bin/e9tool}"
if [[ ! -x "$E9TOOL" ]]; then
  E9TOOL="${E9TOOL_FALLBACK:-e9tool}"
fi
EXTRA_ARGS=("$@")
PYTHON="${PYTHON:-$ROOT_DIR/.venv-boasan/bin/python}"
if [[ ! -x "$PYTHON" ]]; then
  PYTHON="python3"
fi

E9COMPILE="${E9COMPILE:-}"
if [[ -z "$E9COMPILE" && -x "$ROOT_DIR/.tools/e9patch/e9compile.sh" ]]; then
  E9COMPILE="$ROOT_DIR/.tools/e9patch/e9compile.sh"
fi

E9STDLIB="${E9STDLIB:-}"
if [[ -z "$E9STDLIB" && -f "$ROOT_DIR/.tools/e9patch/examples/stdlib.c" ]]; then
  E9STDLIB="$ROOT_DIR/.tools/e9patch/examples/stdlib.c"
fi

PATCH_ARGS=(
  -m boasan.cli e9-call-patch
  --binary "$BINARY"
  --analysis-dir "$ANALYSIS_DIR"
  --out "$PATCHED_BINARY"
  --rules-out out/e9patch_call_rules.json
  --helper-out out/boasan_e9_checks.c
  --e9tool "$E9TOOL"
  --e9-option -100
)
if [[ -n "$E9COMPILE" ]]; then
  PATCH_ARGS+=(--e9compile "$E9COMPILE")
fi
if [[ -n "$E9STDLIB" ]]; then
  PATCH_ARGS+=(--e9-stdlib "$E9STDLIB")
fi
PATCH_ARGS+=("${EXTRA_ARGS[@]}")

cd "$ROOT_DIR"

PYTHONPATH="$ROOT_DIR" "$PYTHON" "${PATCH_ARGS[@]}"

printf 'Generated E9Patch call-helper backend outputs:\n'
printf '  %s\n' "$ROOT_DIR/$PATCHED_BINARY"
printf '  %s\n' "$ROOT_DIR/out/boasan_e9_checks.c"
printf '  %s\n' "$ROOT_DIR/out/e9patch_call_rules.json"
printf '  %s\n' "$ROOT_DIR/out/e9patch_call_manifest.json"
