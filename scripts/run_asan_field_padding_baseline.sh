#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-$ROOT/out/asan-field-padding-v1}"
CXX="${CXX:-clang++}"

mkdir -p "$OUT"

set +e
"$CXX" -O1 -g -fsanitize=address -fsanitize-address-field-padding=2 \
  "$ROOT/tests/synthetic/asan_field_padding_cpp.cc" -o "$OUT/field_padding_baseline" \
  > "$OUT/build.log" 2>&1
build_rc=$?
if [[ $build_rc -eq 0 ]]; then
  "$OUT/field_padding_baseline" 20 > "$OUT/run.log" 2>&1
  run_rc=$?
else
  run_rc=127
fi
set -e

reported=0
if [[ -f "$OUT/run.log" ]] && grep -q "intra-object-overflow\\|AddressSanitizer" "$OUT/run.log"; then
  reported=1
fi

cat > "$OUT/asan_field_padding_summary.json" <<JSON
{
  "compiler": "$CXX",
  "build_returncode": $build_rc,
  "run_returncode": $run_rc,
  "asan_reported": $reported,
  "scope": "source-required C++ ASan field-padding contextual baseline"
}
JSON

cat > "$OUT/asan_field_padding_summary.md" <<MD
# ASan Field-Padding Contextual Baseline

- Compiler: \`$CXX\`
- Build return code: \`$build_rc\`
- Run return code: \`$run_rc\`
- ASan reported: \`$reported\`

This is a source-required C++ contextual baseline. It is not binary-only and
may perturb object layout.
MD

cat "$OUT/asan_field_padding_summary.md"
