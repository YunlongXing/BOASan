#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${OUT:-$ROOT/out/realworld-project-scan-v1}"
WORK="${WORK:-$OUT/work}"
SRC="$WORK/src"
BUILD="$WORK/build"
PREFIX="$WORK/prefix"
SCANS="$OUT/scans"
LOGS="$OUT/logs"
PROJECTS="${PROJECTS:-file libarchive}"
JOBS="${JOBS:-2}"
ANALYZE_TIMEOUT="${ANALYZE_TIMEOUT:-240}"
BUILD_JOBS="${BUILD_JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)}"

mkdir -p "$SRC" "$BUILD" "$PREFIX" "$SCANS" "$LOGS"

clone_or_update() {
  local name="$1"
  local url="$2"
  local branch="${3:-}"
  local dest="$SRC/$name"
  if [[ ! -d "$dest/.git" ]]; then
    if [[ -n "$branch" ]]; then
      git clone --depth 1 --branch "$branch" "$url" "$dest"
    else
      git clone --depth 1 "$url" "$dest"
    fi
  else
    git -C "$dest" fetch --depth 1 origin
    git -C "$dest" pull --ff-only || true
  fi
}

build_file() {
  clone_or_update file https://github.com/file/file.git master
  local src="$SRC/file"
  local build="$BUILD/file"
  mkdir -p "$build"
  (
    set -x
    cd "$src"
    autoreconf -f -i
  ) >"$LOGS/file.autoreconf.log" 2>&1
  (
    set -x
    cd "$build"
    "$src/configure" --prefix="$PREFIX/file" --disable-shared --enable-static
    make -j"$BUILD_JOBS"
  ) >"$LOGS/file.build.log" 2>&1
}

build_libarchive() {
  clone_or_update libarchive https://github.com/libarchive/libarchive.git master
  local src="$SRC/libarchive"
  local build="$BUILD/libarchive"
  cmake -S "$src" -B "$build" \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DENABLE_TEST=OFF \
    -DENABLE_INSTALL=OFF \
    -DENABLE_WERROR=OFF \
    >"$LOGS/libarchive.cmake.log" 2>&1
  cmake --build "$build" -j"$BUILD_JOBS" >"$LOGS/libarchive.build.log" 2>&1
}

build_project() {
  local project="$1"
  case "$project" in
    file) build_file ;;
    libarchive) build_libarchive ;;
    *)
      echo "unknown project: $project" >&2
      return 2
      ;;
  esac
}

scan_project() {
  local project="$1"
  local root="$BUILD/$project"
  local out="$SCANS/$project"
  if [[ ! -d "$root" ]]; then
    echo "missing build root for $project: $root" >&2
    return 2
  fi
  (
    cd "$ROOT"
    python3 -m boasan.cli batch-binaries \
      --root "$root" \
      --out "$out" \
      --timeout "$ANALYZE_TIMEOUT" \
      --jobs "$JOBS" \
      --max-disasm-instructions 100000 \
      --max-text-bytes 5000000 \
      --max-cfg-nodes 1 \
      --max-access-objects 512
  ) 2>&1 | tee "$LOGS/$project.scan.log"
}

write_aggregate() {
  python3 - "$OUT" "$PROJECTS" <<'PY'
import json
import sys
from pathlib import Path

out = Path(sys.argv[1])
projects = sys.argv[2].split()
rows = []
top_candidates = []
for project in projects:
    scan_dir = out / "scans" / project
    summary_path = scan_dir / "batch_summary.json"
    results_path = scan_dir / "case_results.json"
    if not summary_path.exists():
        rows.append({"project": project, "status": "missing_summary"})
        continue
    summary = json.loads(summary_path.read_text())
    results = json.loads(results_path.read_text()) if results_path.exists() else []
    row = {
        "project": project,
        "status": "scanned",
        "inventory": summary.get("inventory_count", 0),
        "analyzed": summary.get("analyzed_count", 0),
        "failed": summary.get("failed_count", 0),
        "nondegraded": summary.get("nondegraded_analyzed_count", 0),
        "with_instrumentation": summary.get("cases_with_instrumentation", 0),
        "with_fatal_checks": summary.get("cases_with_fatal_checks", 0),
        "fatal_checks": summary.get("total_fatal_checks", 0),
        "high_conf_array_fields": summary.get("total_high_confidence_array_fields", 0),
        "instrumentation_points": summary.get("total_instrumentation_points", 0),
        "degraded": summary.get("degraded_count", 0),
        "point_counts": summary.get("point_counts_by_kind", {}),
    }
    rows.append(row)
    for result in results:
        fatal = int(result.get("fatal_check_count", 0) or 0)
        instr = int(result.get("instrumentation_point_count", 0) or 0)
        high_arrays = int(result.get("high_confidence_array_field_count", 0) or 0)
        if fatal or high_arrays or instr:
            top_candidates.append({
                "project": project,
                "path": result.get("path"),
                "status": result.get("status"),
                "fatal_checks": fatal,
                "instrumentation_points": instr,
                "high_conf_array_fields": high_arrays,
                "fields": int(result.get("field_count", 0) or 0),
                "objects": int(result.get("object_count", 0) or 0),
                "degraded": bool(result.get("degraded", False)),
                "analysis_dir": result.get("analysis_dir"),
                "point_counts": result.get("point_counts_by_kind", {}),
            })

top_candidates.sort(
    key=lambda r: (
        int(r["fatal_checks"]),
        int(r["high_conf_array_fields"]),
        int(r["instrumentation_points"]),
    ),
    reverse=True,
)
aggregate = {
    "projects": rows,
    "top_candidates": top_candidates[:50],
}
(out / "realworld_scan_summary.json").write_text(json.dumps(aggregate, indent=2, sort_keys=True))

lines = ["# BOASan Real-World Project Scan", ""]
lines.extend([
    "| Project | Inventory | Analyzed | Failed | Non-degraded | With instr. | With fatal | Fatal checks | High-conf arrays |",
    "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
])
for row in rows:
    lines.append(
        f"| {row.get('project')} | {row.get('inventory', 0)} | {row.get('analyzed', 0)} | "
        f"{row.get('failed', 0)} | {row.get('nondegraded', 0)} | "
        f"{row.get('with_instrumentation', 0)} | {row.get('with_fatal_checks', 0)} | "
        f"{row.get('fatal_checks', 0)} | {row.get('high_conf_array_fields', 0)} |"
    )
lines.extend(["", "## Top Candidate Binaries", ""])
if not top_candidates:
    lines.append("No candidate binaries with instrumentation or high-confidence fields were found.")
else:
    lines.extend([
        "| Project | Binary | Fatal | Instr. | High-conf arrays | Degraded |",
        "| --- | --- | ---: | ---: | ---: | --- |",
    ])
    for item in top_candidates[:25]:
        lines.append(
            f"| {item['project']} | `{item['path']}` | {item['fatal_checks']} | "
            f"{item['instrumentation_points']} | {item['high_conf_array_fields']} | "
            f"{item['degraded']} |"
        )
(out / "realworld_scan_summary.md").write_text("\n".join(lines) + "\n")
PY
}

main() {
  echo "BOASan root: $ROOT"
  echo "Output: $OUT"
  echo "Projects: $PROJECTS"
  for project in $PROJECTS; do
    echo "== build $project =="
    build_project "$project"
    echo "== scan $project =="
    scan_project "$project"
  done
  write_aggregate
  echo "wrote $OUT/realworld_scan_summary.md"
}

main "$@"
