#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNS_ROOT="${1:?usage: scripts/reproduce_target24.sh <exact-replay-runs-root> [out-dir]}"
OUT="${2:-$ROOT_DIR/out/reproduce-target24}"
cd "$ROOT_DIR"
rm -rf "$OUT"
for cfg in o1_nopie_unstripped o1_nopie_stripped o1_pie_unstripped o1_pie_stripped \
           o2_nopie_unstripped o2_nopie_stripped o2_pie_unstripped o2_pie_stripped; do
  bash scripts/run_e9patch_exact_replay_batch.sh \
    "$RUNS_ROOT/$cfg" \
    "$OUT/$cfg-pdfium" \
    --include-bulk \
    --only cve_2015_1359
done
for cfg in o2_nopie_unstripped o2_pie_unstripped; do
  bash scripts/run_e9patch_exact_replay_batch.sh \
    "$RUNS_ROOT/$cfg" \
    "$OUT/$cfg-openssl" \
    --include-bulk \
    --only cve_2022_3602 \
    --only cve_2022_3786
done
python3 - "$OUT" <<'PY'
from pathlib import Path
import json
import sys
root = Path(sys.argv[1])
keys = ["case_count", "supported_count", "patched_count", "report_count", "true_positive", "false_negative", "false_positive", "true_negative", "unsupported_positive", "unsupported_negative"]
agg = {key: 0 for key in keys}
for path in sorted(root.glob("*/e9patch_exact_batch_summary.json")):
    data = json.loads(path.read_text(encoding="utf-8"))
    for key in keys:
        agg[key] += int(data.get(key) or 0)
(root / "target_24_summary.json").write_text(json.dumps(agg, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps(agg, indent=2, sort_keys=True))
PY
