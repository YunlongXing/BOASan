#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
WORK_DIR=${1:-/tmp/boasan-upstream-cve-2024-26889}
TRIGGER_LENGTH=${2:-16}
PYTHON=${PYTHON:-python3}
CC=${CC:-cc}
BOASAN_OPT=${BOASAN_OPT:-O0}
BOASAN_PIE=${BOASAN_PIE:-no}
BOASAN_STRIPPED=${BOASAN_STRIPPED:-no}
BOASAN_MIN_FIELD_SIZE=${BOASAN_MIN_FIELD_SIZE:-4}
BOASAN_COALESCE_INDEXED_SUBFIELDS=${BOASAN_COALESCE_INDEXED_SUBFIELDS:-yes}

SRC="$ROOT_DIR/datasets/upstream_replay/harnesses/cve_2024_26889_linux_hci_core_upstream_adapted_replay.c"
RUNTIME="$ROOT_DIR/build/runtime/libboasan_rt.so"
VULN_REF="81137162bfaa7278785b24c1fd2e9e74f082e8e4^"
FIX_COMMIT="81137162bfaa7278785b24c1fd2e9e74f082e8e4"

rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR/build" "$WORK_DIR/analysis" "$WORK_DIR/logs" "$WORK_DIR/upstream"

curl -fsSL "https://raw.githubusercontent.com/torvalds/linux/${VULN_REF}/net/bluetooth/hci_core.c" \
  -o "$WORK_DIR/upstream/hci_core_vulnerable.c"
curl -fsSL "https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/patch/?id=${FIX_COMMIT}" \
  -o "$WORK_DIR/upstream/cve_2024_26889_fix.patch"
grep -q 'strcpy(di.name, hdev->name);' "$WORK_DIR/upstream/hci_core_vulnerable.c"
grep -q 'strscpy(di.name, hdev->name, sizeof(di.name));' "$WORK_DIR/upstream/cve_2024_26889_fix.patch"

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
import os
import pathlib
import sys

work = pathlib.Path(sys.argv[1])
trigger_length = int(sys.argv[2], 0)
object_size = int(sys.argv[3], 0)
field_offset = int(sys.argv[4], 0)
field_size = int(sys.argv[5], 0)


def read_rc(name: str) -> int | None:
    path = work / "logs" / f"{name}.rc"
    return int(path.read_text().strip()) if path.exists() else None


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
    "id": "cve_2024_26889_linux_hci_core_upstream_adapted",
    "cve_id": "CVE-2024-26889",
    "project": "linux",
    "mode": "upstream_source_adapted_replay",
    "replay_scope": "upstream hci_core.c provenance plus user-mode stubs",
    "trigger_length": trigger_length,
    "expected_bug": trigger_length + 1 > field_size,
    "metadata_source": "unknown",
    "build_config": {
        "opt": os.environ.get("BOASAN_OPT", "O0"),
        "pie": os.environ.get("BOASAN_PIE", "no"),
        "stripped": os.environ.get("BOASAN_STRIPPED", "no"),
    },
    "layout": {
        "object_type": "struct hci_dev_info_replay",
        "object_size": object_size,
        "field_name": "name",
        "field_offset": field_offset,
        "field_size": field_size,
    },
    "upstream": {
        "vulnerable_source": str(work / "upstream" / "hci_core_vulnerable.c"),
        "fix_patch": str(work / "upstream" / "cve_2024_26889_fix.patch"),
        "fix_commit": "81137162bfaa7278785b24c1fd2e9e74f082e8e4",
        "vulnerable_statement": "strcpy(di.name, hdev->name);",
        "fixed_statement": "strscpy(di.name, hdev->name, sizeof(di.name));",
    },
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

(work / "upstream_replay_summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True))
print(json.dumps({key: summary[key] for key in ("native", "asan", "boasan_preload", "metadata_source")}, indent=2, sort_keys=True))
PY
