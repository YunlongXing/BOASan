#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SUITE="${1:-$ROOT/datasets/hard_negative}"
OUT="${2:-$ROOT/out/hard-negative-v1}"
CC="${CC:-cc}"
RUNTIME="${BOASAN_RUNTIME:-$ROOT/build/runtime/libboasan_rt.so}"

mkdir -p "$OUT/build" "$OUT/analysis" "$OUT/metadata" "$OUT/logs"

if [[ ! -f "$SUITE/manifest.json" ]]; then
  python3 -m boasan.cli hard-negative-suite --out "$SUITE"
fi

python3 - "$SUITE" "$OUT" "$CC" "$RUNTIME" <<'PY'
import json
import os
import subprocess
import sys
from pathlib import Path

suite = Path(sys.argv[1])
out = Path(sys.argv[2])
cc = sys.argv[3]
runtime = Path(sys.argv[4])
manifest = json.loads((suite / "manifest.json").read_text())
results = []

def run(cmd, **kwargs):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False, **kwargs)

for case in manifest["cases"]:
    case_id = case["id"]
    src = suite / case["source"]
    binary = out / "build" / case_id
    analysis = out / "analysis" / case_id
    metadata = out / "metadata" / f"{case_id}.meta"
    metadata_summary = out / "metadata" / f"{case_id}.summary.json"
    compile_cmd = [cc, "-O2", "-g", "-fno-pie", "-no-pie", str(src), "-o", str(binary)]
    compiled = run(compile_cmd, timeout=60)
    row = {
        "id": case_id,
        "feature": case["feature"],
        "expected_boasan_report": False,
        "compile_returncode": compiled.returncode,
        "boasan_reported": False,
        "status": "compile_failed" if compiled.returncode else "pending",
    }
    (out / "logs" / f"{case_id}.compile.log").write_text(compiled.stdout)
    if compiled.returncode != 0:
        results.append(row)
        continue

    native = run([str(binary)], timeout=10)
    row["native_returncode"] = native.returncode
    (out / "logs" / f"{case_id}.native.log").write_text(native.stdout)

    analysis.mkdir(parents=True, exist_ok=True)
    analyze = run(["python3", "-m", "boasan.cli", "analyze", str(binary), "--out", str(analysis)], cwd=str(Path.cwd()), timeout=120)
    row["analyze_returncode"] = analyze.returncode
    (out / "logs" / f"{case_id}.analyze.log").write_text(analyze.stdout)

    preload = None
    if analyze.returncode == 0 and runtime.exists():
        meta = run([
            "python3", "-m", "boasan.cli", "preload-metadata",
            "--analysis-dir", str(analysis),
            "--metadata", str(metadata),
            "--summary", str(metadata_summary),
        ], cwd=str(Path.cwd()), timeout=60)
        row["metadata_returncode"] = meta.returncode
        (out / "logs" / f"{case_id}.metadata.log").write_text(meta.stdout)
        env = os.environ.copy()
        env["LD_PRELOAD"] = str(runtime)
        env["BOASAN_PRELOAD_METADATA"] = str(metadata)
        env["BOASAN_OPTIONS"] = "halt_on_error=0"
        preload = run([str(binary)], env=env, timeout=10)
        row["preload_returncode"] = preload.returncode
        row["boasan_reported"] = "BOASan: intra-object overflow" in preload.stdout
        (out / "logs" / f"{case_id}.preload.log").write_text(preload.stdout)
    row["status"] = "false_positive" if row["boasan_reported"] else "clean"
    results.append(row)

summary = {
    "case_count": len(results),
    "compiled_count": sum(1 for row in results if row.get("compile_returncode") == 0),
    "analyzed_count": sum(1 for row in results if row.get("analyze_returncode") == 0),
    "boasan_report_count": sum(1 for row in results if row.get("boasan_reported")),
    "false_positive_count": sum(1 for row in results if row.get("status") == "false_positive"),
    "results": results,
}
(out / "hard_negative_summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True))
lines = [
    "# BOASan Hard-Negative Runtime Summary",
    "",
    f"- Cases: `{summary['case_count']}`",
    f"- Compiled: `{summary['compiled_count']}`",
    f"- Analyzed: `{summary['analyzed_count']}`",
    f"- BOASan reports: `{summary['boasan_report_count']}`",
    "",
    "| Case | Feature | Status |",
    "| --- | --- | --- |",
]
for row in results:
    lines.append(f"| `{row['id']}` | {row['feature']} | {row['status']} |")
(out / "hard_negative_summary.md").write_text("\n".join(lines) + "\n")
print(json.dumps(summary, indent=2, sort_keys=True))
PY
