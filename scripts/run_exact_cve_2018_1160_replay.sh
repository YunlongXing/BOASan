#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
WORK_DIR=${1:-/tmp/boasan-exact-cve-2018-1160}
TRIGGER_LENGTH=${2:-12}
PYTHON=${PYTHON:-python3}
CC=${CC:-cc}
BOASAN_OPT=${BOASAN_OPT:-O0}
BOASAN_PIE=${BOASAN_PIE:-no}
BOASAN_STRIPPED=${BOASAN_STRIPPED:-no}
BOASAN_MIN_FIELD_SIZE=${BOASAN_MIN_FIELD_SIZE:-4}
BOASAN_COALESCE_INDEXED_SUBFIELDS=${BOASAN_COALESCE_INDEXED_SUBFIELDS:-yes}
SRC="$ROOT_DIR/datasets/exact_replay/harnesses/cve_2018_1160_netatalk_dsi_opensession_exact_function_replay.c"
RUNTIME="$ROOT_DIR/build/runtime/libboasan_rt.so"

rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR/build" "$WORK_DIR/analysis" "$WORK_DIR/logs"

if [ ! -f "$RUNTIME" ]; then
  "$ROOT_DIR/scripts/build_runtime.sh" >"$WORK_DIR/logs/build_runtime.log" 2>&1
fi

OPT_FLAG="$BOASAN_OPT"
case "$OPT_FLAG" in
  -*) ;;
  *) OPT_FLAG="-$OPT_FLAG" ;;
esac
COMMON_CFLAGS=(
  "$OPT_FLAG"
  -g
  -w
  -fno-omit-frame-pointer
  -fno-stack-protector
  -fno-builtin-memcpy
  -fno-builtin-memmove
  -fno-builtin-memset
  -fno-builtin-strcpy
  -fno-builtin-strncpy
  -U_FORTIFY_SOURCE
  -D_FORTIFY_SOURCE=0
)
if [ "$BOASAN_PIE" = "yes" ]; then
  COMMON_CFLAGS+=(-fPIE -pie)
else
  COMMON_CFLAGS+=(-fno-pie -no-pie)
fi
if [ "$BOASAN_STRIPPED" = "yes" ]; then
  COMMON_CFLAGS+=(-s)
fi

"$CC" "${COMMON_CFLAGS[@]}" "$SRC" -o "$WORK_DIR/build/native"
"$CC" "${COMMON_CFLAGS[@]}" -fsanitize=address "$SRC" -o "$WORK_DIR/build/asan"

read -r OBJECT_SIZE FIELD_OFFSET FIELD_SIZE < <("$WORK_DIR/build/native" --layout)
cat >"$WORK_DIR/boasan_exact_sidecar.meta" <<EOF
# object_size field_offset field_size kind confidence
$OBJECT_SIZE $FIELD_OFFSET $FIELD_SIZE 1 100
EOF

set +e
"$WORK_DIR/build/native" "$TRIGGER_LENGTH" >"$WORK_DIR/logs/native.log" 2>&1
echo $? >"$WORK_DIR/logs/native.rc"
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:abort_on_error=1 \
  "$WORK_DIR/build/asan" "$TRIGGER_LENGTH" >"$WORK_DIR/logs/asan.log" 2>&1
echo $? >"$WORK_DIR/logs/asan.rc"
"$PYTHON" -m boasan.cli analyze "$WORK_DIR/build/native" --out "$WORK_DIR/analysis" --no-analysis-budget \
  >"$WORK_DIR/logs/analyze.log" 2>&1
echo $? >"$WORK_DIR/logs/analyze.rc"
PRELOAD_FLAGS=(--min-field-size "$BOASAN_MIN_FIELD_SIZE")
if [ "$BOASAN_COALESCE_INDEXED_SUBFIELDS" = "no" ]; then
  PRELOAD_FLAGS+=(--no-coalesce-indexed-subfields)
fi
"$PYTHON" -m boasan.cli preload-metadata \
  --analysis-dir "$WORK_DIR/analysis" \
  --metadata "$WORK_DIR/boasan_preload.meta" \
  --summary "$WORK_DIR/preload_summary.json" \
  "${PRELOAD_FLAGS[@]}" \
  >"$WORK_DIR/logs/preload_metadata.log" 2>&1
echo $? >"$WORK_DIR/logs/preload_metadata.rc"
LD_PRELOAD="$RUNTIME" \
BOASAN_PRELOAD_METADATA="$WORK_DIR/boasan_preload.meta" \
BOASAN_OPTIONS=halt_on_error=1 \
  "$WORK_DIR/build/native" "$TRIGGER_LENGTH" >"$WORK_DIR/logs/boasan_preload.log" 2>&1
echo $? >"$WORK_DIR/logs/boasan_preload.rc"
set -e

"$PYTHON" - "$WORK_DIR" "$TRIGGER_LENGTH" "$OBJECT_SIZE" "$FIELD_OFFSET" "$FIELD_SIZE" <<'PY'
from __future__ import annotations

import json
import pathlib
import sys

work = pathlib.Path(sys.argv[1])
trigger_length = int(sys.argv[2], 0)
object_size = int(sys.argv[3], 0)
field_offset = int(sys.argv[4], 0)
field_size = int(sys.argv[5], 0)


def read_rc(name: str) -> int | None:
    path = work / "logs" / f"{name}.rc"
    if not path.exists():
        return None
    return int(path.read_text().strip())


def read_log(name: str) -> str:
    path = work / "logs" / f"{name}.log"
    return path.read_text(errors="replace") if path.exists() else ""


def classify(name: str) -> dict[str, object]:
    rc = read_rc(name)
    log = read_log(name)
    if name == "asan":
        reported = "ERROR: AddressSanitizer" in log
        status = "asan_report" if reported else ("clean_exit" if rc == 0 else "nonzero_exit")
    elif name.startswith("boasan"):
        reported = "BOASan: intra-object overflow" in log
        status = "boasan_report" if reported else ("clean_exit" if rc == 0 else "nonzero_exit")
    else:
        reported = False
        status = "clean_exit" if rc == 0 else "nonzero_exit"
    return {
        "status": status,
        "returncode": rc,
        "reported": reported,
        "log_tail": log[-2000:],
    }


summary: dict[str, object] = {
    "trigger_length": trigger_length,
    "expected_bug": trigger_length > field_size,
    "metadata_source": "unknown",
    "build_config": {
        "opt": __import__("os").environ.get("BOASAN_OPT", "O0"),
        "pie": __import__("os").environ.get("BOASAN_PIE", "no"),
        "stripped": __import__("os").environ.get("BOASAN_STRIPPED", "no"),
        "min_field_size": int(__import__("os").environ.get("BOASAN_MIN_FIELD_SIZE", "4")),
        "coalesce_indexed_subfields": __import__("os").environ.get("BOASAN_COALESCE_INDEXED_SUBFIELDS", "yes") != "no",
    },
    "layout": {
        "object_type": "DSI_replay",
        "object_size": object_size,
        "field_name": "attn_quantum",
        "field_offset": field_offset,
        "field_size": field_size,
    },
    "preload_metadata": str(work / "boasan_preload.meta"),
    "exact_sidecar_metadata": str(work / "boasan_exact_sidecar.meta"),
    "native": classify("native"),
    "asan": classify("asan"),
    "boasan_preload": classify("boasan_preload"),
    "analysis": {
        "status": "clean_exit" if read_rc("analyze") == 0 else "nonzero_exit",
        "returncode": read_rc("analyze"),
        "log_tail": read_log("analyze")[-2000:],
    },
    "preload_metadata_generation": {
        "status": "clean_exit" if read_rc("preload_metadata") == 0 else "nonzero_exit",
        "returncode": read_rc("preload_metadata"),
        "log_tail": read_log("preload_metadata")[-2000:],
    },
}

for rel in ("analysis/report.json", "analysis/fields.json", "analysis/accesses.json", "preload_summary.json"):
    path = work / rel
    if path.exists():
        try:
            summary[rel] = json.loads(path.read_text())
        except json.JSONDecodeError:
            summary[rel] = path.read_text(errors="replace")[-4000:]

preload_summary = summary.get("preload_summary.json")
if isinstance(preload_summary, dict) and int(preload_summary.get("entry_count", 0) or 0) > 0:
    summary["metadata_source"] = "binary_recovered_layout"
else:
    summary["metadata_source"] = "binary_recovery_failed"

(work / "exact_replay_run_summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True))
print(json.dumps({key: summary[key] for key in ("native", "asan", "boasan_preload")}, indent=2, sort_keys=True))
PY
