#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-$ROOT/out/artifact-smoke-v1}"
HARD_SUITE="$OUT/hard_negative"
HARD_RESULTS="$OUT/hard_negative_results"
EXPANSION="$OUT/evaluation_expansion"
RUNTIME="$ROOT/build/runtime/libboasan_rt.so"

mkdir -p "$OUT"
cd "$ROOT"

./scripts/build_runtime.sh
python3 -m boasan.cli hard-negative-suite --out "$HARD_SUITE"
BOASAN_RUNTIME="$RUNTIME" ./scripts/run_hard_negative_suite.sh "$HARD_SUITE" "$HARD_RESULTS"
python3 -m boasan.cli evaluation-expansion \
  --hard-negative-out "$HARD_SUITE" \
  --hard-negative-results "$HARD_RESULTS" \
  --out "$EXPANSION"

python3 - "$OUT" "$HARD_RESULTS" "$EXPANSION" <<'PY'
import json
import sys
from pathlib import Path

out = Path(sys.argv[1])
hard = Path(sys.argv[2])
expansion = Path(sys.argv[3])
hard_summary = json.loads((hard / "hard_negative_summary.json").read_text())
expansion_summary = json.loads((expansion / "evaluation_expansion_summary.json").read_text())
summary = {
    "status": "pass" if hard_summary.get("false_positive_count") == 0 and hard_summary.get("analyzed_count") == hard_summary.get("case_count") else "fail",
    "hard_negative": {
        "case_count": hard_summary.get("case_count", 0),
        "compiled_count": hard_summary.get("compiled_count", 0),
        "analyzed_count": hard_summary.get("analyzed_count", 0),
        "boasan_report_count": hard_summary.get("boasan_report_count", 0),
        "false_positive_count": hard_summary.get("false_positive_count", 0),
    },
    "evaluation_expansion": {
        "real_world_analyzed": expansion_summary.get("real_world_static_coverage", {}).get("analyzed_binaries", 0),
        "hard_negative_cases": expansion_summary.get("hard_negative_suite", {}).get("case_count", 0),
        "hard_negative_reports": expansion_summary.get("hard_negative_suite", {}).get("boasan_report_count", 0),
    },
}
(out / "artifact_smoke_summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
(out / "artifact_smoke_summary.md").write_text(
    "\n".join([
        "# BOASan Artifact Smoke Summary",
        "",
        f"- Status: `{summary['status']}`",
        f"- Hard-negative cases: `{summary['hard_negative']['case_count']}`",
        f"- Hard-negative analyzed: `{summary['hard_negative']['analyzed_count']}`",
        f"- BOASan reports: `{summary['hard_negative']['boasan_report_count']}`",
        f"- False positives: `{summary['hard_negative']['false_positive_count']}`",
        "",
    ])
)
print(json.dumps(summary, indent=2, sort_keys=True))
PY
