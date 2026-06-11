#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-$ROOT_DIR/out/experiment-closure-v1}"
PYTHON_BIN="${PYTHON:-python3}"
RUNTIME="${BOASAN_RUNTIME:-$ROOT_DIR/build/runtime/libboasan_rt.so}"

EXACT_MANIFEST="${EXACT_MANIFEST:-$ROOT_DIR/datasets/exact_replay/manifest.json}"
OPENSSL_EXACT_MANIFEST="${OPENSSL_EXACT_MANIFEST:-$ROOT_DIR/datasets/exact_replay/openssl_a2ulabel_manifest.json}"
CVE_MANIFEST="${CVE_MANIFEST:-$ROOT_DIR/datasets/cve/manifest.yaml}"
E9_MATRIX_DIR="${E9_MATRIX_DIR:-$ROOT_DIR/results/remote-2026-06-07/e9patch-backend-matrix-v5}"
TRUE_EXPERIMENT="${TRUE_EXPERIMENT:-$ROOT_DIR/results/remote-2026-06-05/optimization-matrix-full-v1/true/o0_nopie_unstripped}"
BENIGN_TARGET_COUNT="${BENIGN_TARGET_COUNT:-2000}"
APPS_TARGET_COUNT="${APPS_TARGET_COUNT:-500}"

cd "$ROOT_DIR"
mkdir -p "$OUT_DIR"

if [[ ! -f "$RUNTIME" ]]; then
  "$ROOT_DIR/scripts/build_runtime.sh"
fi

"$PYTHON_BIN" -m boasan.cli exact-replay-summary \
  --manifest "$EXACT_MANIFEST" \
  --out "$OUT_DIR/exact-replay-summary"

"$PYTHON_BIN" -m boasan.cli exact-replay-candidates \
  --exact-manifest "$EXACT_MANIFEST" \
  --out "$OUT_DIR/exact-replay-expansion-candidates"

"$PYTHON_BIN" -m boasan.cli run-cve-corpus \
  --manifest "$CVE_MANIFEST" \
  --out "$OUT_DIR/cve-derived-full" \
  --compile-timeout 120 \
  --analyze-timeout 180 \
  --run-timeout 30

if [[ -f "$OPENSSL_EXACT_MANIFEST" ]]; then
  "$PYTHON_BIN" -m boasan.cli run-cve-corpus \
    --manifest "$OPENSSL_EXACT_MANIFEST" \
    --out "$OUT_DIR/openssl-a2ulabel-exact" \
    --compile-timeout 120 \
    --analyze-timeout 180 \
    --run-timeout 30
fi

if [[ -d "$E9_MATRIX_DIR" ]]; then
  "$PYTHON_BIN" -m boasan.cli e9-diagnose \
    --matrix-dir "$E9_MATRIX_DIR" \
    --out "$OUT_DIR/e9patch-diagnosis"
fi

"$PYTHON_BIN" -m boasan.cli benign-workload \
  --suite broad \
  --target-count "$BENIGN_TARGET_COUNT" \
  --runtime "$RUNTIME" \
  --out "$OUT_DIR/benign-workload-broad-${BENIGN_TARGET_COUNT}" \
  --analyze-timeout 180 \
  --run-timeout 10

"$PYTHON_BIN" -m boasan.cli benign-workload \
  --suite apps \
  --target-count "$APPS_TARGET_COUNT" \
  --runtime "$RUNTIME" \
  --out "$OUT_DIR/apps-workload-${APPS_TARGET_COUNT}" \
  --analyze-timeout 240 \
  --run-timeout 20

"$PYTHON_BIN" -m boasan.cli source-available-eval \
  --true-experiment "$TRUE_EXPERIMENT" \
  --cve-run "$OUT_DIR/cve-derived-full" \
  --out "$OUT_DIR/source-available-eval"

"$PYTHON_BIN" -m boasan.cli ablation-eval \
  --true-experiment "$TRUE_EXPERIMENT" \
  --cve-run "$OUT_DIR/cve-derived-full" \
  --source-available "$OUT_DIR/source-available-eval" \
  --exact-replay "$OUT_DIR/exact-replay-summary" \
  --benign-runtime "$OUT_DIR/benign-workload-broad-${BENIGN_TARGET_COUNT}" \
  --out "$OUT_DIR/ablation-pack"

"$PYTHON_BIN" -m boasan.cli paper-eval \
  --true-experiment "$TRUE_EXPERIMENT" \
  --cve-run "$OUT_DIR/cve-derived-full" \
  --benign-runtime "$OUT_DIR/benign-workload-broad-${BENIGN_TARGET_COUNT}" \
  --exact-cve-replay "$OUT_DIR/exact-replay-summary" \
  --e9-diagnosis "$OUT_DIR/e9patch-diagnosis" \
  --out "$OUT_DIR/paper-eval-pack"

cat >"$OUT_DIR/README.md" <<EOF
# BOASan Experiment Closure Pack

- Exact replay summary: \`exact-replay-summary/\`
- Exact replay candidates: \`exact-replay-expansion-candidates/\`
- CVE-derived expansion run: \`cve-derived-full/\`
- OpenSSL exact-function replay: \`openssl-a2ulabel-exact/\`
- E9Patch diagnosis: \`e9patch-diagnosis/\`
- Broad benign workload: \`benign-workload-broad-${BENIGN_TARGET_COUNT}/\`
- Application workload: \`apps-workload-${APPS_TARGET_COUNT}/\`
- Source-available comparison: \`source-available-eval/\`
- Ablation pack: \`ablation-pack/\`
- Paper eval pack: \`paper-eval-pack/\`

Claim discipline: exact replay counts come only from \`$EXACT_MANIFEST\`.
CVE-derived expansion cases are reported separately unless individually
verified against original vulnerable versions and triggers.
EOF

echo "Experiment closure output: $OUT_DIR"
