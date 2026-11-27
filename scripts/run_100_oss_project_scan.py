#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

ROOT = Path(os.environ.get("BOASAN_ROOT", "/home/dragon/boasan"))
PYTHON = os.environ.get("PYTHON", "/home/dragon/boasan_venv/bin/python")
OUT = Path(os.environ.get("OUT", "/home/dragon/boasan_100_project_scan_v1"))
RUNTIME = Path(os.environ.get("BOASAN_RUNTIME", str(ROOT / "build/runtime/libboasan_rt.so")))
LIMIT = int(os.environ.get("LIMIT", "100"))
JOBS = int(os.environ.get("JOBS", "2"))
ANALYZE_TIMEOUT = int(os.environ.get("ANALYZE_TIMEOUT", "180"))
RUN_TIMEOUT = int(os.environ.get("RUN_TIMEOUT", "5"))
MAX_SIZE = int(os.environ.get("MAX_SIZE", str(8 * 1024 * 1024)))

OUT.mkdir(parents=True, exist_ok=True)
ANALYSIS = OUT / "analysis"
METADATA = OUT / "metadata"
LOGS = OUT / "logs"
for p in (ANALYSIS, METADATA, LOGS):
    p.mkdir(parents=True, exist_ok=True)

SKIP_NAMES = {
    "python3", "python3.10", "python3.11", "perl", "ruby", "node", "php", "java",
    "gcc", "g++", "clang", "clang++", "ld", "as", "cc", "c++", "make", "cmake",
}
PREFERRED_KEYWORDS = [
    "tar", "zip", "unzip", "gzip", "bzip", "xz", "lz", "zstd", "archive", "cpio",
    "png", "jpeg", "jpg", "tiff", "webp", "gif", "image", "convert", "magick",
    "xml", "json", "yaml", "sqlite", "db", "curl", "wget", "ssh", "ssl", "crypto",
    "pdf", "objdump", "readelf", "file", "strings", "sed", "awk", "grep", "sort", "uniq",
]

@dataclass
class ProjectBinary:
    source_package: str
    binary_package: str
    binary_name: str
    path: str
    size: int
    priority: int

@dataclass
class ScanRow:
    source_package: str
    binary_package: str
    binary_name: str
    path: str
    status: str
    analysis_dir: str | None = None
    metadata_path: str | None = None
    metadata_entries: int = 0
    function_count: int = 0
    object_count: int = 0
    field_count: int = 0
    high_confidence_array_fields: int = 0
    instrumentation_points: int = 0
    fatal_checks: int = 0
    degraded: bool = False
    smoke_command: list[str] | None = None
    native_status: str | None = None
    native_returncode: int | None = None
    boasan_status: str | None = None
    boasan_returncode: int | None = None
    boasan_reported: bool = False
    boasan_log_tail: str = ""
    error: str = ""


def run(cmd: list[str], *, timeout: int, env: dict[str, str] | None = None, cwd: Path | None = None, input_data: bytes | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        input=input_data.decode("latin1") if input_data is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        cwd=str(cwd) if cwd else None,
        env=env,
        check=False,
    )


def is_elf_x86_64(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            data = f.read(20)
        return len(data) >= 20 and data[:4] == b"\x7fELF" and data[4] == 2 and int.from_bytes(data[18:20], "little") == 62
    except OSError:
        return False


def dpkg_owner(path: Path) -> tuple[str, str]:
    try:
        cp = run(["dpkg-query", "-S", str(path)], timeout=5)
        if cp.returncode != 0:
            return ("unknown", "unknown")
        pkg = cp.stdout.split(":", 1)[0].split(",", 1)[0].strip()
        if not pkg:
            return ("unknown", "unknown")
        src = run(["dpkg-query", "-W", "-f=${source:Package} ${binary:Package}\\n", pkg], timeout=5)
        if src.returncode == 0 and src.stdout.strip():
            parts = src.stdout.strip().split()
            if len(parts) >= 2:
                return (parts[0], parts[1])
            return (parts[0], pkg)
        return (pkg, pkg)
    except Exception:
        return ("unknown", "unknown")


def priority_for(path: Path, source: str) -> int:
    text = f"{path.name} {source}".lower()
    score = 0
    for i, kw in enumerate(PREFERRED_KEYWORDS):
        if kw in text:
            score += 100 - i
    try:
        size = path.stat().st_size
        if 20_000 <= size <= MAX_SIZE:
            score += 10
    except OSError:
        pass
    return score


def inventory() -> list[ProjectBinary]:
    candidates: list[ProjectBinary] = []
    for path in sorted(Path("/usr/bin").iterdir()):
        if not path.is_file() or path.is_symlink() or not os.access(path, os.X_OK | os.R_OK):
            continue
        if path.name in SKIP_NAMES:
            continue
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size <= 4096 or size > MAX_SIZE:
            continue
        if not is_elf_x86_64(path):
            continue
        source, binary_pkg = dpkg_owner(path)
        if source == "unknown":
            source = path.name
        candidates.append(ProjectBinary(source, binary_pkg, path.name, str(path), size, priority_for(path, source)))
    candidates.sort(key=lambda x: (-x.priority, x.source_package, x.binary_name))
    selected: list[ProjectBinary] = []
    seen_sources: set[str] = set()
    for item in candidates:
        if item.source_package in seen_sources:
            continue
        selected.append(item)
        seen_sources.add(item.source_package)
        if len(selected) >= LIMIT:
            break
    if len(selected) < LIMIT:
        for item in candidates:
            key = f"{item.source_package}:{item.binary_name}"
            if key in seen_sources:
                continue
            selected.append(item)
            seen_sources.add(key)
            if len(selected) >= LIMIT:
                break
    return selected


def safe_id(item: ProjectBinary) -> str:
    value = f"{item.source_package}__{item.binary_name}"
    return re.sub(r"[^A-Za-z0-9_.-]+", "__", value).strip("_")[:120]


def status_from_returncode(returncode: int | None) -> str:
    if returncode is None:
        return "timeout"
    return "ok" if returncode == 0 else "nonzero"


def smoke_commands(path: str) -> list[list[str]]:
    name = Path(path).name
    cmds: list[list[str]] = []
    for flag in ("--help", "--version", "-h", "-V"):
        cmds.append([path, flag])
    # Parser-ish commands with tiny harmless stdin where common tools accept stdin.
    if name in {"file"}:
        cmds.insert(0, [path, "/bin/ls"])
    return cmds


def run_smoke(item: ProjectBinary, meta: Path, log_prefix: Path) -> tuple[list[str] | None, str | None, int | None, str | None, int | None, bool, str]:
    env = os.environ.copy()
    env["LD_PRELOAD"] = str(RUNTIME)
    env["BOASAN_PRELOAD_METADATA"] = str(meta)
    env["BOASAN_OPTIONS"] = "halt_on_error=0"
    last_tail = ""
    for idx, cmd in enumerate(smoke_commands(item.path), 1):
        try:
            native = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=RUN_TIMEOUT, check=False)
            boasan = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=RUN_TIMEOUT, env=env, check=False)
            (log_prefix.parent / f"{log_prefix.name}.smoke{idx}.native.log").write_text(native.stdout[-12000:])
            (log_prefix.parent / f"{log_prefix.name}.smoke{idx}.boasan.log").write_text(boasan.stdout[-12000:])
            last_tail = boasan.stdout[-4000:]
            reported = "BOASan: intra-object overflow" in boasan.stdout
            mismatch = native.returncode != boasan.returncode
            if reported or not mismatch or idx == len(smoke_commands(item.path)):
                return (cmd, status_from_returncode(native.returncode), native.returncode, status_from_returncode(boasan.returncode), boasan.returncode, reported, last_tail)
        except subprocess.TimeoutExpired as exc:
            text = ((exc.stdout or "") + (exc.stderr or ""))[-4000:] if isinstance(exc.stdout, str) else ""
            last_tail = text
            continue
        except Exception as exc:
            last_tail = str(exc)
            continue
    return (None, None, None, None, None, False, last_tail)


def scan_one(item: ProjectBinary) -> ScanRow:
    sid = safe_id(item)
    out_dir = ANALYSIS / sid
    meta = METADATA / f"{sid}.meta"
    meta_summary = METADATA / f"{sid}.json"
    log_prefix = LOGS / sid
    row = ScanRow(item.source_package, item.binary_package, item.binary_name, item.path, "started")
    try:
        cmd = [
            PYTHON, "-m", "boasan.cli", "analyze", item.path, "--out", str(out_dir),
            "--max-disasm-instructions", "100000",
            "--max-text-bytes", "5000000",
            "--max-cfg-nodes", "1",
            "--max-access-objects", "512",
        ]
        cp = run(cmd, timeout=ANALYZE_TIMEOUT, cwd=ROOT)
        (LOGS / f"{sid}.analyze.log").write_text(cp.stdout[-20000:])
        if cp.returncode != 0:
            row.status = "analyze_failed"
            row.error = cp.stdout[-4000:]
            return row
        report_path = out_dir / "report.json"
        if not report_path.exists():
            row.status = "missing_report"
            return row
        report = json.loads(report_path.read_text())
        row.status = "analyzed"
        row.analysis_dir = str(out_dir)
        row.function_count = int(report.get("function_count", 0) or 0)
        row.object_count = int(report.get("object_count", 0) or 0)
        row.field_count = int(report.get("field_count", 0) or 0)
        row.high_confidence_array_fields = int(report.get("high_confidence_array_field_count", 0) or 0)
        row.instrumentation_points = int(report.get("instrumentation_point_count", 0) or 0)
        row.fatal_checks = int(report.get("fatal_check_count", 0) or 0)
        row.degraded = bool(report.get("degraded", False))
        mcmd = [
            PYTHON, "-m", "boasan.cli", "preload-metadata",
            "--analysis-dir", str(out_dir),
            "--metadata", str(meta),
            "--summary", str(meta_summary),
            "--include-layout-gaps",
            "--include-indexed-fields",
        ]
        mcp = run(mcmd, timeout=60, cwd=ROOT)
        (LOGS / f"{sid}.metadata.log").write_text(mcp.stdout[-12000:])
        if mcp.returncode == 0 and meta_summary.exists():
            ms = json.loads(meta_summary.read_text())
            row.metadata_path = str(meta)
            row.metadata_entries = int(ms.get("entry_count", 0) or 0)
        if row.metadata_entries > 0 and RUNTIME.exists():
            cmd_used, ns, nrc, bs, brc, reported, tail = run_smoke(item, meta, log_prefix)
            row.smoke_command = cmd_used
            row.native_status = ns
            row.native_returncode = nrc
            row.boasan_status = bs
            row.boasan_returncode = brc
            row.boasan_reported = reported
            row.boasan_log_tail = tail[-4000:]
        return row
    except subprocess.TimeoutExpired as exc:
        row.status = "timeout"
        row.error = str(exc)
        return row
    except Exception as exc:
        row.status = "error"
        row.error = repr(exc)
        return row


def write_outputs(items: list[ProjectBinary], rows: list[ScanRow]) -> None:
    (OUT / "manifest.json").write_text(json.dumps([asdict(x) for x in items], indent=2, sort_keys=True))
    (OUT / "results.json").write_text(json.dumps([asdict(x) for x in rows], indent=2, sort_keys=True))
    summary = {
        "limit": LIMIT,
        "selected_projects": len(items),
        "completed": len(rows),
        "analyzed": sum(1 for r in rows if r.status == "analyzed"),
        "failed": sum(1 for r in rows if r.status != "analyzed"),
        "with_static_fatal_checks": sum(1 for r in rows if r.fatal_checks > 0),
        "total_static_fatal_checks": sum(r.fatal_checks for r in rows),
        "with_metadata": sum(1 for r in rows if r.metadata_entries > 0),
        "total_metadata_entries": sum(r.metadata_entries for r in rows),
        "runtime_reports": sum(1 for r in rows if r.boasan_reported),
        "status_mismatches": sum(1 for r in rows if r.native_returncode is not None and r.boasan_returncode is not None and r.native_returncode != r.boasan_returncode),
    }
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True))
    lines = ["# BOASan 100 Open-Source Project Scan", ""]
    lines.append("## Summary")
    lines.append("")
    lines.extend(["| Metric | Value |", "| --- | ---: |"])
    for k, v in summary.items():
        lines.append(f"| {k} | {v} |")
    lines.append("")
    lines.append("## Runtime Report Candidates")
    lines.append("")
    reports = [r for r in rows if r.boasan_reported]
    if not reports:
        lines.append("No BOASan runtime reports were observed in smoke workloads.")
    else:
        lines.extend(["| Source package | Binary | Command | Native rc | BOASan rc |", "| --- | --- | --- | ---: | ---: |"])
        for r in reports[:50]:
            cmd_text = " ".join(r.smoke_command or [])
            lines.append(f"| {r.source_package} | `{r.path}` | `{cmd_text}` | {r.native_returncode} | {r.boasan_returncode} |")
    lines.append("")
    lines.append("## Top Static Candidates")
    lines.append("")
    top = sorted(rows, key=lambda r: (r.fatal_checks, r.high_confidence_array_fields, r.instrumentation_points), reverse=True)
    lines.extend(["| Source package | Binary | Fatal checks | High-conf arrays | Metadata entries | Degraded |", "| --- | --- | ---: | ---: | ---: | --- |"])
    for r in top[:30]:
        lines.append(f"| {r.source_package} | `{r.path}` | {r.fatal_checks} | {r.high_confidence_array_fields} | {r.metadata_entries} | {r.degraded} |")
    (OUT / "summary.md").write_text("\n".join(lines) + "\n")


def main() -> int:
    start = time.time()
    items = inventory()
    write_outputs(items, [])
    rows: list[ScanRow] = []
    print(f"selected {len(items)} project binaries", flush=True)
    with ThreadPoolExecutor(max_workers=JOBS) as pool:
        future_map = {pool.submit(scan_one, item): item for item in items}
        for idx, fut in enumerate(as_completed(future_map), 1):
            item = future_map[fut]
            row = fut.result()
            rows.append(row)
            write_outputs(items, rows)
            print(f"[{idx}/{len(items)}] {item.source_package}/{item.binary_name}: {row.status} fatal={row.fatal_checks} meta={row.metadata_entries} report={row.boasan_reported}", flush=True)
    write_outputs(items, rows)
    print(f"done in {time.time() - start:.1f}s; output={OUT}", flush=True)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
