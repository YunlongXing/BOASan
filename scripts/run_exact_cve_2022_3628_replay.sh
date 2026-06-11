#!/usr/bin/env bash
set -u

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
WORK_DIR=${1:-/tmp/boasan-exact-cve-2022-3628}
TRIGGER_INDEX=${2:-16}
PYTHON=${PYTHON:-python3}
CC=${CC:-cc}
BOASAN_OPT=${BOASAN_OPT:-O0}
BOASAN_PIE=${BOASAN_PIE:-no}
BOASAN_STRIPPED=${BOASAN_STRIPPED:-no}
BOASAN_MIN_FIELD_SIZE=${BOASAN_MIN_FIELD_SIZE:-4}
BOASAN_COALESCE_INDEXED_SUBFIELDS=${BOASAN_COALESCE_INDEXED_SUBFIELDS:-yes}
SRC="$ROOT_DIR/datasets/exact_replay/harnesses/cve_2022_3628_brcmfmac_iflist_exact_function_replay.c"
RUNTIME="$ROOT_DIR/build/runtime/libboasan_rt.so"

rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR/build" "$WORK_DIR/analysis" "$WORK_DIR/logs"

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

set +e
"$WORK_DIR/build/native" "$TRIGGER_INDEX" >"$WORK_DIR/logs/native.log" 2>&1
echo $? >"$WORK_DIR/logs/native.rc"
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:abort_on_error=1 "$WORK_DIR/build/asan" "$TRIGGER_INDEX" >"$WORK_DIR/logs/asan.log" 2>&1
echo $? >"$WORK_DIR/logs/asan.rc"
set -e

"$PYTHON" -m boasan.cli analyze "$WORK_DIR/build/native" --out "$WORK_DIR/analysis" --no-analysis-budget >"$WORK_DIR/logs/analyze.log" 2>&1
PRELOAD_FLAGS=(--include-indexed-fields --min-field-size "$BOASAN_MIN_FIELD_SIZE")
if [ "$BOASAN_COALESCE_INDEXED_SUBFIELDS" = "no" ]; then
  PRELOAD_FLAGS+=(--no-coalesce-indexed-subfields)
fi
"$PYTHON" -m boasan.cli preload-metadata \
  --analysis-dir "$WORK_DIR/analysis" \
  --metadata "$WORK_DIR/boasan_preload.meta" \
  --summary "$WORK_DIR/preload_summary.json" \
  "${PRELOAD_FLAGS[@]}" \
  >"$WORK_DIR/logs/preload_metadata.log" 2>&1
"$PYTHON" -m boasan.cli trap-patch \
  --binary "$WORK_DIR/build/native" \
  --analysis-dir "$WORK_DIR/analysis" \
  --out "$WORK_DIR/build/boasan_trap" \
  --metadata "$WORK_DIR/boasan_trap.meta" >"$WORK_DIR/logs/trap_patch.log" 2>&1

set +e
LD_PRELOAD="$RUNTIME" \
BOASAN_PRELOAD_METADATA="$WORK_DIR/boasan_preload.meta" \
BOASAN_TRAP_METADATA="$WORK_DIR/boasan_trap.meta" \
BOASAN_OPTIONS=halt_on_error=1 \
  "$WORK_DIR/build/boasan_trap" "$TRIGGER_INDEX" >"$WORK_DIR/logs/boasan_trap.log" 2>&1
echo $? >"$WORK_DIR/logs/boasan_trap.rc"
set -e

"$PYTHON" - "$WORK_DIR" "$TRIGGER_INDEX" <<'PY'
import json
import pathlib
import sys

work = pathlib.Path(sys.argv[1])
trigger_index = int(sys.argv[2], 0)
summary = {}
summary["trigger_index"] = trigger_index
summary["expected_bug"] = trigger_index >= 16
summary["build_config"] = {
    "opt": __import__("os").environ.get("BOASAN_OPT", "O0"),
    "pie": __import__("os").environ.get("BOASAN_PIE", "no"),
    "stripped": __import__("os").environ.get("BOASAN_STRIPPED", "no"),
    "min_field_size": int(__import__("os").environ.get("BOASAN_MIN_FIELD_SIZE", "4")),
    "coalesce_indexed_subfields": __import__("os").environ.get("BOASAN_COALESCE_INDEXED_SUBFIELDS", "yes") != "no",
}
for name in ("native", "asan", "boasan_trap"):
    rc_path = work / "logs" / f"{name}.rc"
    log_path = work / "logs" / f"{name}.log"
    log = log_path.read_text(errors="replace") if log_path.exists() else ""
    marker = "BOASan: intra-object overflow" if name.startswith("boasan") else "ERROR: AddressSanitizer"
    reported = marker in log
    if name == "asan":
        status = "asan_report" if reported else ("clean_exit" if rc_path.exists() and int(rc_path.read_text().strip()) == 0 else "nonzero_exit")
    elif name.startswith("boasan"):
        status = "boasan_report" if reported else ("clean_exit" if rc_path.exists() and int(rc_path.read_text().strip()) == 0 else "nonzero_exit")
    else:
        status = "clean_exit" if rc_path.exists() and int(rc_path.read_text().strip()) == 0 else "nonzero_exit"
    summary[name] = {
        "returncode": int(rc_path.read_text().strip()) if rc_path.exists() else None,
        "reported": reported,
        "status": status,
        "log_tail": log[-2000:],
    }

for rel in ("analysis/report.json", "analysis/fields.json", "analysis/accesses.json", "preload_summary.json", "boasan_trap.json"):
    path = work / rel
    if path.exists():
        summary[rel] = json.loads(path.read_text())

preload_summary = summary.get("preload_summary.json")
trap_summary = summary.get("boasan_trap.json")
if isinstance(preload_summary, dict) and int(preload_summary.get("entry_count", 0) or 0) > 0:
    summary["metadata_source"] = "binary_recovered_layout"
elif isinstance(trap_summary, dict) and int(trap_summary.get("patch_count", 0) or 0) > 0:
    summary["metadata_source"] = "binary_recovered_patch_only"
else:
    summary["metadata_source"] = "binary_recovery_failed"

(work / "exact_replay_run_summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True))
print(json.dumps({key: summary[key] for key in ("native", "asan", "boasan_trap")}, indent=2, sort_keys=True))
PY
