from __future__ import annotations

import json
import bz2
import gzip
import hashlib
import lzma
import os
import re
import shutil
import subprocess
import statistics
import sys
import tarfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .backends.preload_metadata_backend import generate_preload_metadata
from .metadata import write_json


BOASAN_REPORT = "BOASan: intra-object overflow"
BOASAN_STATS_RE = re.compile(
    r"BOASan: stats field_checks=(?P<field_checks>\d+) "
    r"field_reports=(?P<field_reports>\d+) live_objects=(?P<live_objects>\d+)"
)


@dataclass(frozen=True)
class WorkloadSpec:
    id: str
    executable: str
    args: list[str] = field(default_factory=list)
    stdin: str | None = None


@dataclass
class WorkloadResult:
    id: str
    executable: str
    argv: list[str]
    status: str
    metadata_entries: int = 0
    native_status: str | None = None
    preload_status: str | None = None
    boasan_reported: bool = False
    native_returncode: int | None = None
    preload_returncode: int | None = None
    native_elapsed_sec: float | None = None
    preload_elapsed_sec: float | None = None
    runtime_field_checks: int = 0
    runtime_field_reports: int = 0
    runtime_live_objects: int = 0
    analysis_dir: str | None = None
    metadata_path: str | None = None
    log: str = ""


@dataclass
class AnalysisCacheEntry:
    executable: str
    status: str
    metadata_entries: int = 0
    analysis_dir: str | None = None
    metadata_path: str | None = None
    metadata_summary: str | None = None
    log: str = ""


def _prepare_inputs(input_dir: Path) -> dict[str, str]:
    input_dir.mkdir(parents=True, exist_ok=True)
    sample = input_dir / "sample.txt"
    sample.write_text(
        "\n".join(
            [
                "alpha:1:the quick brown fox",
                "beta:2:field boundary",
                "alpha:3:binary-only sanitizer",
                "gamma:4:benign workload replay",
                "alpha:5:structured input",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    numbers = input_dir / "numbers.txt"
    numbers.write_text("10\n2\n2\n30\n4\n4\n4\n", encoding="utf-8")
    words = input_dir / "words.txt"
    words.write_text("packet\nheader\nchecksum\nheader\n", encoding="utf-8")
    csv = input_dir / "records.csv"
    csv.write_text(
        "name,count,tag\nalpha,3,packet\nbeta,7,header\ngamma,11,checksum\n",
        encoding="utf-8",
    )
    jsonl = input_dir / "events.jsonl"
    jsonl.write_text(
        '{"event":"alpha","size":16}\n{"event":"beta","size":32}\n{"event":"gamma","size":64}\n',
        encoding="utf-8",
    )
    app_dir = input_dir / "apps"
    app_dir.mkdir(parents=True, exist_ok=True)
    app_text = app_dir / "document.txt"
    app_text.write_text(
        "\n".join(
            f"record {i:04d}: packet header checksum field boundary {i % 17}"
            for i in range(512)
        )
        + "\n",
        encoding="utf-8",
    )
    app_csv = app_dir / "dataset.csv"
    app_csv.write_text(
        "id,kind,value\n"
        + "\n".join(f"{i},kind{i % 7},{i * 13 % 101}" for i in range(512))
        + "\n",
        encoding="utf-8",
    )
    app_json = app_dir / "dataset.jsonl"
    app_json.write_text(
        "\n".join(f'{{"id":{i},"tag":"kind{i % 7}","value":{i * 13 % 101}}}' for i in range(512))
        + "\n",
        encoding="utf-8",
    )
    app_tar = app_dir / "bundle.tar"
    with tarfile.open(app_tar, "w") as archive:
        archive.add(app_text, arcname="document.txt")
        archive.add(app_csv, arcname="dataset.csv")
        archive.add(app_json, arcname="dataset.jsonl")
    app_gz = app_dir / "document.txt.gz"
    app_gz.write_bytes(gzip.compress(app_text.read_bytes()))
    app_bz2 = app_dir / "document.txt.bz2"
    app_bz2.write_bytes(bz2.compress(app_text.read_bytes()))
    app_xz = app_dir / "document.txt.xz"
    app_xz.write_bytes(lzma.compress(app_text.read_bytes()))
    git_repo = app_dir / "gitrepo"
    git_repo.mkdir(exist_ok=True)
    (git_repo / "README.txt").write_text("BOASan benign application workload\n", encoding="utf-8")
    (git_repo / "data.txt").write_text(app_text.read_text(encoding="utf-8")[:4096], encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(git_repo)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    subprocess.run(["git", "-C", str(git_repo), "add", "."], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    subprocess.run(
        ["git", "-C", str(git_repo), "-c", "user.email=boasan@example.invalid", "-c", "user.name=BOASan", "commit", "-q", "-m", "seed"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return {
        "sample": str(sample),
        "numbers": str(numbers),
        "words": str(words),
        "csv": str(csv),
        "jsonl": str(jsonl),
        "stdin_sample": sample.read_text(encoding="utf-8"),
        "stdin_numbers": numbers.read_text(encoding="utf-8"),
        "stdin_words": words.read_text(encoding="utf-8"),
        "app_dir": str(app_dir),
        "app_text": str(app_text),
        "app_csv": str(app_csv),
        "app_json": str(app_json),
        "app_tar": str(app_tar),
        "app_gz": str(app_gz),
        "app_bz2": str(app_bz2),
        "app_xz": str(app_xz),
        "git_repo": str(git_repo),
        "ls": "/bin/ls",
        "true": "/bin/true",
    }


def _small_workloads(inputs: dict[str, str]) -> list[WorkloadSpec]:
    return [
        WorkloadSpec("true", "true"),
        WorkloadSpec("echo", "echo", ["boasan", "benign", "workload"]),
        WorkloadSpec("printf", "printf", ["field:%s\\n", "boundary"]),
        WorkloadSpec("head", "head", ["-n", "3", inputs["sample"]]),
        WorkloadSpec("tail", "tail", ["-n", "2", inputs["sample"]]),
        WorkloadSpec("wc", "wc", ["-c", inputs["sample"]]),
        WorkloadSpec("grep", "grep", ["-n", "alpha", inputs["sample"]]),
        WorkloadSpec("sort", "sort", [inputs["numbers"]]),
        WorkloadSpec("uniq", "uniq", [inputs["numbers"]]),
        WorkloadSpec("cut", "cut", ["-d", ":", "-f", "1", inputs["sample"]]),
        WorkloadSpec("sha256sum", "sha256sum", [inputs["sample"]]),
        WorkloadSpec("stat", "stat", [inputs["sample"]]),
        WorkloadSpec("basename", "basename", [inputs["sample"]]),
        WorkloadSpec("dirname", "dirname", [inputs["sample"]]),
        WorkloadSpec("seq", "seq", ["1", "10"]),
        WorkloadSpec("factor", "factor", ["123456"]),
        WorkloadSpec("readelf", "readelf", ["-h", inputs["ls"]]),
        WorkloadSpec("objdump", "objdump", ["-f", inputs["ls"]]),
        WorkloadSpec("strings", "strings", ["-n", "20", inputs["true"]]),
        WorkloadSpec("file", "file", [inputs["sample"]]),
    ]


def _safe_case_id(prefix: str, index: int) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", prefix).strip("_").lower()
    safe = safe[:64] or "case"
    return f"{index:04d}_{safe}"


def _append_specs(specs: list[WorkloadSpec], seen: set[tuple[str, tuple[str, ...], str | None]], rows: list[tuple[str, str, list[str], str | None]]) -> None:
    for executable, label, args, stdin in rows:
        key = (executable, tuple(args), stdin)
        if key in seen:
            continue
        seen.add(key)
        specs.append(WorkloadSpec(_safe_case_id(f"{executable}_{label}", len(specs) + 1), executable, args, stdin))


def _system_workloads(inputs: dict[str, str], target_count: int) -> list[WorkloadSpec]:
    specs = _small_workloads(inputs)
    seen = {(spec.executable, tuple(spec.args), spec.stdin) for spec in specs}
    files = [inputs["sample"], inputs["numbers"], inputs["words"], inputs["csv"], inputs["jsonl"]]
    text_patterns = ["alpha", "beta", "gamma", "packet", "header", "checksum", "missing"]
    binaries = [path for path in [inputs["ls"], inputs["true"], shutil.which("grep") or "", shutil.which("sed") or ""] if path]

    rows: list[tuple[str, str, list[str], str | None]] = []
    for file_path in files:
        for count in range(1, 8):
            rows.append(("head", f"n{count}_{Path(file_path).name}", ["-n", str(count), file_path], None))
            rows.append(("tail", f"n{count}_{Path(file_path).name}", ["-n", str(count), file_path], None))
        for flag in ["-c", "-l", "-w", "-m"]:
            rows.append(("wc", f"{flag}_{Path(file_path).name}", [flag, file_path], None))
        for pattern in text_patterns:
            rows.append(("grep", f"{pattern}_{Path(file_path).name}", ["-n", pattern, file_path], None))
            rows.append(("grep", f"count_{pattern}_{Path(file_path).name}", ["-c", pattern, file_path], None))
            rows.append(("grep", f"ignore_{pattern}_{Path(file_path).name}", ["-i", pattern.upper(), file_path], None))
        for flag in [[], ["-r"], ["-u"], ["-n"], ["-g"]]:
            rows.append(("sort", f"{'_'.join(flag) or 'plain'}_{Path(file_path).name}", [*flag, file_path], None))
        for flag in [[], ["-c"], ["-u"]]:
            rows.append(("uniq", f"{'_'.join(flag) or 'plain'}_{Path(file_path).name}", [*flag, file_path], None))

    for field in ["1", "2", "3"]:
        rows.append(("cut", f"colon_f{field}", ["-d", ":", "-f", field, inputs["sample"]], None))
        rows.append(("cut", f"comma_f{field}", ["-d", ",", "-f", field, inputs["csv"]], None))
    for expr in ["1,3p", "/alpha/p", "/header/p"]:
        rows.append(("sed", f"print_{expr}", ["-n", expr, inputs["sample"]], None))
    for expr in ["s/alpha/ALPHA/g", "s/header/HEADER/g", "s/[0-9]/#/g"]:
        rows.append(("sed", f"subst_{expr}", [expr, inputs["sample"]], None))
    for program in ["{print $1}", "{print NF}", "length($0) > 8 {print $0}"]:
        rows.append(("awk", f"awk_{program}", ["-F:", program, inputs["sample"]], None))
    for args, stdin_name in [
        (["a-z", "A-Z"], "stdin_sample"),
        (["0-9", "#"], "stdin_numbers"),
        (["-d", "aeiou"], "stdin_words"),
    ]:
        rows.append(("tr", f"{'_'.join(args)}_{stdin_name}", args, inputs[stdin_name]))
    for number in ["1", "7", "42", "123456", "4294967295"]:
        rows.append(("factor", f"n{number}", [number], None))
    for start in range(1, 20):
        rows.append(("seq", f"{start}_{start + 9}", [str(start), str(start + 9)], None))
    for file_path in files:
        for tool in ["sha256sum", "md5sum", "cksum", "stat", "file"]:
            rows.append((tool, Path(file_path).name, [file_path], None))
        rows.append(("basename", Path(file_path).name, [file_path], None))
        rows.append(("dirname", Path(file_path).name, [file_path], None))
    for binary in binaries:
        rows.append(("readelf", f"h_{Path(binary).name}", ["-h", binary], None))
        rows.append(("objdump", f"f_{Path(binary).name}", ["-f", binary], None))
        for size in ["6", "12", "20"]:
            rows.append(("strings", f"n{size}_{Path(binary).name}", ["-n", size, binary], None))
    for word in ["boasan", "field", "boundary", "checksum", "packet"]:
        rows.append(("printf", f"word_{word}", ["%s\\n", word], None))
        rows.append(("echo", f"word_{word}", [word, "benign", "workload"], None))

    # Repeat deterministic, finite workload variants until the requested scale is
    # reached.  The repeated groups use different argv payloads so they still
    # exercise parser and formatting paths.
    cycle = 0
    while len(specs) + len(rows) < target_count:
        cycle += 1
        rows.append(("printf", f"cycle_{cycle}", ["case-%04d:%s\\n", str(cycle), "boasan"], None))
        rows.append(("grep", f"cycle_{cycle}", ["-n", str(cycle % 10), inputs["numbers"]], None))
        rows.append(("seq", f"cycle_{cycle}", [str(cycle), str(cycle + 3)], None))

    _append_specs(specs, seen, rows)
    while len(specs) < target_count:
        cycle += 1
        args = ["case-%04d:%s\\n", str(cycle), f"boasan-{cycle}"]
        key = ("printf", tuple(args), None)
        if key in seen:
            continue
        seen.add(key)
        specs.append(WorkloadSpec(_safe_case_id(f"printf_fill_{cycle}", len(specs) + 1), "printf", args))
    return specs[:target_count]


def _broad_workloads(inputs: dict[str, str], target_count: int) -> list[WorkloadSpec]:
    specs = _system_workloads(inputs, min(target_count, 1000))
    seen = {(spec.executable, tuple(spec.args), spec.stdin) for spec in specs}
    files = [inputs["sample"], inputs["numbers"], inputs["words"], inputs["csv"], inputs["jsonl"]]
    rows: list[tuple[str, str, list[str], str | None]] = []

    for file_path in files:
        name = Path(file_path).name
        rows.extend(
            [
                ("cat", name, [file_path], None),
                ("nl", name, [file_path], None),
                ("od", f"bytes_{name}", ["-An", "-tx1", "-N", "64", file_path], None),
                ("hexdump", f"head_{name}", ["-C", "-n", "64", file_path], None),
                ("paste", name, [file_path, file_path], None),
                ("rev", name, [file_path], None),
            ]
        )
    rows.extend(
        [
            ("comm", "numbers_words", ["-12", inputs["numbers"], inputs["numbers"]], None),
            ("join", "records", ["-t", ",", inputs["csv"], inputs["csv"]], None),
            ("xargs", "echo_words", ["echo"], inputs["stdin_words"]),
            ("fold", "sample40", ["-w", "40", inputs["sample"]], None),
            ("fmt", "sample", [inputs["sample"]], None),
            ("expand", "sample", [inputs["sample"]], None),
            ("unexpand", "sample", [inputs["sample"]], None),
        ]
    )
    for command, args in [
        ("date", ["-u", "+%Y-%m-%dT%H:%M:%SZ"]),
        ("uname", ["-a"]),
        ("whoami", []),
        ("id", []),
        ("pwd", []),
        ("env", []),
        ("printenv", ["PATH"]),
        ("false", []),
        ("test", ["-f", inputs["sample"]]),
        ("expr", ["7", "+", "35"]),
        ("printf", ["%08x\\n", "3735928559"]),
    ]:
        rows.append((command, "_".join(args) or "plain", args, None))
    binary_targets = [path for path in [inputs["ls"], inputs["true"], shutil.which("grep") or "", shutil.which("sed") or ""] if path]
    for binary in binary_targets:
        stem = Path(binary).name
        for tool, args in [
            ("readelf", ["-S", binary]),
            ("readelf", ["-s", binary]),
            ("objdump", ["-h", binary]),
            ("objdump", ["-t", binary]),
            ("nm", ["-D", binary]),
            ("size", [binary]),
            ("addr2line", ["-e", binary, "0"]),
        ]:
            rows.append((tool, f"{stem}_{'_'.join(args[:1])}", args, None))

    _append_specs(specs, seen, rows)
    cycle = 0
    while len(specs) < target_count:
        cycle += 1
        payload = f"broad-{cycle:04d}"
        for row in (
            ("printf", f"fill_{cycle}", ["%s:%d\\n", payload, str(cycle)], None),
            ("grep", f"fill_{cycle}", ["-n", str(cycle % 10), inputs["numbers"]], None),
            ("sed", f"fill_{cycle}", [f"s/{cycle % 10}/#/g", inputs["numbers"]], None),
        ):
            _append_specs(specs, seen, [row])
            if len(specs) >= target_count:
                break
    return specs[:target_count]


def _application_workloads(inputs: dict[str, str], target_count: int) -> list[WorkloadSpec]:
    specs: list[WorkloadSpec] = []
    seen: set[tuple[str, tuple[str, ...], str | None]] = set()
    app_dir = inputs["app_dir"]
    app_text = inputs["app_text"]
    app_csv = inputs["app_csv"]
    app_json = inputs["app_json"]
    app_tar = inputs["app_tar"]
    app_gz = inputs["app_gz"]
    app_bz2 = inputs["app_bz2"]
    app_xz = inputs["app_xz"]
    git_repo = inputs["git_repo"]
    rows: list[tuple[str, str, list[str], str | None]] = [
        ("tar", "archive_app_dir", ["-cf", "-", "-C", app_dir, "."], None),
        ("tar", "list_app_archive", ["-tf", app_tar], None),
        ("gzip", "compress_text", ["-c", app_text], None),
        ("gzip", "test_text", ["-t", app_gz], None),
        ("gzip", "decompress_text", ["-dc", app_gz], None),
        ("bzip2", "compress_text", ["-c", app_text], None),
        ("bzip2", "decompress_text", ["-dc", app_bz2], None),
        ("xz", "compress_text", ["-c", app_text], None),
        ("xz", "decompress_text", ["-dc", app_xz], None),
        ("openssl", "sha256_text", ["dgst", "-sha256", app_text], None),
        ("openssl", "base64_text", ["base64", "-in", app_text], None),
        ("openssl", "rand_hex", ["rand", "-hex", "64"], None),
        ("sqlite3", "csv_count", [":memory:", f".mode csv\n.import {app_csv} t\nselect count(*) from t;\n"], None),
        ("sqlite3", "csv_group", [":memory:", f".mode csv\n.import {app_csv} t\nselect kind,count(*) from t group by kind order by kind;\n"], None),
        ("git", "status", ["-C", git_repo, "status", "--short"], None),
        ("git", "log", ["-C", git_repo, "log", "--oneline", "-1"], None),
        ("git", "grep", ["-C", git_repo, "grep", "-n", "packet"], None),
        ("git", "diff", ["-C", git_repo, "diff", "--stat"], None),
        ("python3", "json_parse", ["-c", "import json,sys; print(sum(1 for _ in map(json.loads, open(sys.argv[1]))))", app_json], None),
        ("python3", "csv_parse", ["-c", "import csv,sys; print(sum(1 for _ in csv.DictReader(open(sys.argv[1]))))", app_csv], None),
        ("wc", "line_count", ["-l", app_text], None),
        ("awk", "csv_sum", ["-F,", "NR>1 {s+=$3} END {print s}", app_csv], None),
        ("sed", "transform_text", ["s/packet/PACKET/g", app_text], None),
        ("sort", "csv_sort", ["-t", ",", "-k", "2,2", app_csv], None),
        ("uniq", "stdin_unique", ["-c"], inputs["stdin_words"]),
        ("readelf", "dynamic_grep", ["-Ws", shutil.which("grep") or "/bin/grep"], None),
        ("objdump", "disassemble_true", ["-d", inputs["true"]], None),
        ("strings", "openssl_strings", ["-n", "12", shutil.which("openssl") or inputs["true"]], None),
    ]
    if shutil.which("zip"):
        rows.append(("zip", "archive_text", ["-", app_text], None))
    if shutil.which("sha1sum"):
        rows.append(("sha1sum", "text", [app_text], None))
    _append_specs(specs, seen, rows)

    cycle = 0
    while len(specs) < target_count:
        cycle += 1
        rows = [
            ("openssl", f"rand_{cycle}", ["rand", "-hex", str(16 + cycle)], None),
            ("python3", f"calc_{cycle}", ["-c", f"print(sum(i*i for i in range({32 + cycle})))"], None),
            ("git", f"show_{cycle}", ["-C", git_repo, "show", "--stat", "--oneline", f"--format=%h {cycle}", "HEAD"], None),
            ("tar", f"archive_{cycle}", ["--mtime", f"@{cycle}", "-cf", "-", "-C", app_dir, "."], None),
            ("awk", f"filter_{cycle}", ["-F,", f"NR>1 && (($3+{cycle}) % 101)>{cycle % 100} {{c++}} END {{print c+0}}", app_csv], None),
        ]
        _append_specs(specs, seen, rows)
    return specs[:target_count]


def _standard_workloads(inputs: dict[str, str], target_count: int) -> list[WorkloadSpec]:
    specs: list[WorkloadSpec] = []
    seen: set[tuple[str, tuple[str, ...], str | None]] = set()
    files = [inputs["sample"], inputs["numbers"], inputs["words"], inputs["csv"], inputs["jsonl"], inputs["app_text"], inputs["app_csv"]]
    text_patterns = ["alpha", "beta", "gamma", "packet", "header", "checksum", "field", "record", "missing"]
    binary_targets = [
        path
        for path in [
            inputs["ls"],
            inputs["true"],
            shutil.which("grep") or "",
            shutil.which("sed") or "",
            shutil.which("python3") or "",
            shutil.which("openssl") or "",
        ]
        if path
    ]
    rows: list[tuple[str, str, list[str], str | None]] = []

    for file_path in files:
        name = Path(file_path).name
        rows.extend(
            [
                ("cat", name, [file_path], None),
                ("tac", name, [file_path], None),
                ("nl", name, [file_path], None),
                ("wc", f"all_{name}", [file_path], None),
                ("wc", f"bytes_{name}", ["-c", file_path], None),
                ("wc", f"lines_{name}", ["-l", file_path], None),
                ("wc", f"words_{name}", ["-w", file_path], None),
                ("sort", f"plain_{name}", [file_path], None),
                ("sort", f"unique_{name}", ["-u", file_path], None),
                ("sort", f"reverse_{name}", ["-r", file_path], None),
                ("uniq", f"plain_{name}", [file_path], None),
                ("uniq", f"count_{name}", ["-c", file_path], None),
                ("cut", f"bytes_{name}", ["-b", "1-24", file_path], None),
                ("cut", f"chars_{name}", ["-c", "1-32", file_path], None),
                ("paste", name, [file_path, file_path], None),
                ("fold", f"w32_{name}", ["-w", "32", file_path], None),
                ("fmt", name, [file_path], None),
                ("expand", name, [file_path], None),
                ("unexpand", name, [file_path], None),
                ("pr", f"plain_{name}", ["-t", file_path], None),
                ("od", f"hex_{name}", ["-An", "-tx1", "-N", "128", file_path], None),
                ("base64", f"enc_{name}", [file_path], None),
                ("cksum", name, [file_path], None),
                ("md5sum", name, [file_path], None),
                ("sha1sum", name, [file_path], None),
                ("sha256sum", name, [file_path], None),
                ("stat", name, [file_path], None),
                ("file", name, [file_path], None),
                ("basename", name, [file_path], None),
                ("dirname", name, [file_path], None),
                ("realpath", name, [file_path], None),
                ("readlink", f"canonical_{name}", ["-f", file_path], None),
                ("cmp", f"self_{name}", ["-s", file_path, file_path], None),
                ("diff", f"self_{name}", ["-u", file_path, file_path], None),
            ]
        )
        for count in ["1", "2", "4", "8", "16", "32"]:
            rows.append(("head", f"n{count}_{name}", ["-n", count, file_path], None))
            rows.append(("tail", f"n{count}_{name}", ["-n", count, file_path], None))
        for pattern in text_patterns:
            rows.append(("grep", f"{pattern}_{name}", ["-n", pattern, file_path], None))
            rows.append(("grep", f"count_{pattern}_{name}", ["-c", pattern, file_path], None))
            rows.append(("grep", f"ignore_{pattern}_{name}", ["-i", pattern.upper(), file_path], None))
        for expr in ["1,4p", "/alpha/p", "/record/p", "s/field/FIELD/g", "s/[0-9]/#/g"]:
            rows.append(("sed", f"{expr}_{name}", ["-n" if expr.endswith("p") else "-e", expr, file_path], None))
        for program in ["{print $1}", "{print NF}", "length($0) > 24 {print $0}", "END {print NR}"]:
            rows.append(("awk", f"{program}_{name}", [program, file_path], None))

    rows.extend(
        [
            ("comm", "numbers_self", ["-12", inputs["numbers"], inputs["numbers"]], None),
            ("join", "csv_self", ["-t", ",", inputs["csv"], inputs["csv"]], None),
            ("xargs", "echo_words", ["echo"], inputs["stdin_words"]),
            ("tr", "upper_sample", ["a-z", "A-Z"], inputs["stdin_sample"]),
            ("tr", "digits_numbers", ["0-9", "#"], inputs["stdin_numbers"]),
            ("tr", "delete_vowels", ["-d", "aeiou"], inputs["stdin_words"]),
            ("find", "inputs_files", [str(Path(inputs["sample"]).parent), "-maxdepth", "2", "-type", "f", "-print"], None),
            ("ls", "inputs_long", ["-la", str(Path(inputs["sample"]).parent)], None),
            ("du", "inputs_summary", ["-sk", str(Path(inputs["sample"]).parent)], None),
            ("date", "utc", ["-u", "+%Y-%m-%dT%H:%M:%SZ"], None),
            ("uname", "all", ["-a"], None),
            ("id", "plain", [], None),
            ("whoami", "plain", [], None),
            ("pwd", "plain", [], None),
            ("env", "plain", [], None),
            ("printenv", "path", ["PATH"], None),
            ("test", "sample_exists", ["-f", inputs["sample"]], None),
            ("expr", "integer", ["7", "+", "35"], None),
        ]
    )
    for number in ["1", "7", "42", "123456", "4294967295"]:
        rows.append(("factor", f"n{number}", [number], None))
    for start in range(1, 64):
        rows.append(("seq", f"{start}_{start + 5}", [str(start), str(start + 5)], None))
    for binary in binary_targets:
        stem = Path(binary).name
        for tool, args in [
            ("readelf", ["-h", binary]),
            ("readelf", ["-S", binary]),
            ("readelf", ["-Ws", binary]),
            ("objdump", ["-f", binary]),
            ("objdump", ["-h", binary]),
            ("objdump", ["-t", binary]),
            ("nm", ["-D", binary]),
            ("size", [binary]),
            ("addr2line", ["-e", binary, "0"]),
            ("strings", ["-n", "12", binary]),
            ("strings", ["-n", "24", binary]),
        ]:
            rows.append((tool, f"{stem}_{'_'.join(args[:1])}", args, None))

    _append_specs(specs, seen, rows)
    cycle = 0
    while len(specs) < target_count:
        cycle += 1
        rows = [
            ("printf", f"std_{cycle}", ["std-%04d:%s\\n", str(cycle), "boasan"], None),
            ("grep", f"std_{cycle}", ["-n", str(cycle % 10), inputs["numbers"]], None),
            ("sed", f"std_{cycle}", [f"s/{cycle % 10}/#/g", inputs["numbers"]], None),
            ("awk", f"std_{cycle}", [f"{{s+=length($0)+{cycle}}} END {{print s+0}}", inputs["sample"]], None),
            ("seq", f"std_{cycle}", [str(cycle), str(cycle + 3)], None),
        ]
        _append_specs(specs, seen, rows)
    return specs[:target_count]


def default_workloads(input_dir: Path, *, suite: str = "small", target_count: int | None = None) -> list[WorkloadSpec]:
    inputs = _prepare_inputs(input_dir)
    if suite == "small":
        specs = _small_workloads(inputs)
        return specs[:target_count] if target_count is not None else specs
    if suite == "system":
        return _system_workloads(inputs, target_count or 1000)
    if suite == "broad":
        return _broad_workloads(inputs, target_count or 2000)
    if suite == "apps":
        return _application_workloads(inputs, target_count or 500)
    if suite == "standard":
        return _standard_workloads(inputs, target_count or 1500)
    raise ValueError(f"unknown benign workload suite: {suite}")


def _resolve_executable(name: str) -> str | None:
    if "/" in name:
        path = Path(name)
        return str(path) if path.exists() and os.access(path, os.X_OK) else None
    return shutil.which(name)


def _run_command(
    argv: list[str],
    *,
    env: dict[str, str] | None,
    timeout: int,
    stdin: str | None = None,
) -> tuple[str, int | None, float, str]:
    start = time.perf_counter()
    try:
        completed = subprocess.run(
            argv,
            input=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed = time.perf_counter() - start
        stdout = exc.stdout if isinstance(exc.stdout, str) else ""
        return "timeout", None, elapsed, stdout[-8000:]
    elapsed = time.perf_counter() - start
    output = completed.stdout or ""
    if BOASAN_REPORT in output:
        return "boasan_reported", completed.returncode, elapsed, output[-8000:]
    if completed.returncode == 0:
        return "clean", completed.returncode, elapsed, output[-8000:]
    return "nonzero", completed.returncode, elapsed, output[-8000:]


def _count_by(rows: list[WorkloadResult], attr: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in rows:
        value = getattr(row, attr)
        key = str(value if value is not None else "none")
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))


def _result_to_dict(result: WorkloadResult) -> dict[str, Any]:
    return result.__dict__.copy()


def _entry_to_dict(entry: AnalysisCacheEntry) -> dict[str, Any]:
    return entry.__dict__.copy()


def _parse_boasan_stats(output: str) -> dict[str, int]:
    matches = list(BOASAN_STATS_RE.finditer(output or ""))
    if not matches:
        return {"field_checks": 0, "field_reports": 0, "live_objects": 0}
    match = matches[-1]
    return {
        "field_checks": int(match.group("field_checks")),
        "field_reports": int(match.group("field_reports")),
        "live_objects": int(match.group("live_objects")),
    }


def _analysis_cache_id(executable: str) -> str:
    digest = hashlib.sha1(executable.encode("utf-8")).hexdigest()[:12]
    stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", Path(executable).name).strip("_").lower() or "binary"
    return f"{stem}_{digest}"


def _analyze_executable(
    *,
    executable: str,
    analysis_root: Path,
    metadata_root: Path,
    analyze_timeout: int,
    include_layout_gaps: bool,
) -> AnalysisCacheEntry:
    cache_id = _analysis_cache_id(executable)
    analysis_dir = analysis_root / cache_id
    metadata_path = metadata_root / f"{cache_id}.meta"
    metadata_summary = metadata_root / f"{cache_id}.json"
    analyze_cmd = [
        sys.executable,
        "-m",
        "boasan.cli",
        "analyze",
        executable,
        "--out",
        str(analysis_dir),
        "--max-disasm-instructions",
        "50000",
        "--max-text-bytes",
        "2000000",
        "--max-cfg-nodes",
        "1",
        "--max-function-instructions",
        "5000",
        "--max-analyzed-instructions",
        "50000",
        "--max-access-objects",
        "128",
    ]
    analyze_status, analyze_rc, _analyze_elapsed, analyze_log = _run_command(
        analyze_cmd,
        env=os.environ.copy(),
        timeout=analyze_timeout,
    )
    if analyze_status == "timeout":
        return AnalysisCacheEntry(executable, "analyze_timeout", analysis_dir=str(analysis_dir), log=analyze_log)
    if analyze_rc != 0:
        return AnalysisCacheEntry(executable, "analyze_failed", analysis_dir=str(analysis_dir), log=analyze_log)

    try:
        metadata = generate_preload_metadata(
            analysis_dir,
            metadata_path,
            metadata_summary,
            require_bulk_string_evidence=True,
            include_layout_gaps=include_layout_gaps,
            allow_field_evidence_entries=False,
        )
    except Exception as exc:
        return AnalysisCacheEntry(
            executable,
            "metadata_failed",
            analysis_dir=str(analysis_dir),
            log=f"{type(exc).__name__}: {exc}",
        )
    return AnalysisCacheEntry(
        executable,
        "ready",
        metadata_entries=metadata.entry_count,
        analysis_dir=str(analysis_dir),
        metadata_path=str(metadata_path),
        metadata_summary=str(metadata_summary),
    )


def _summarize(
    results: list[WorkloadResult],
    *,
    runtime: Path,
    limit: int | None,
    suite: str,
    target_count: int | None,
    analysis_cache: dict[str, AnalysisCacheEntry],
) -> dict[str, Any]:
    executed = [row for row in results if row.status == "executed"]
    with_metadata = [row for row in executed if row.metadata_entries > 0]
    reported = [row for row in executed if row.boasan_reported]
    timed = [
        row
        for row in executed
        if row.native_elapsed_sec is not None
        and row.preload_elapsed_sec is not None
        and row.native_elapsed_sec > 0
        and row.native_status == row.preload_status
        and row.native_status not in {"timeout", None}
    ]
    ratios = [float(row.preload_elapsed_sec) / float(row.native_elapsed_sec) for row in timed]
    cache_status: dict[str, int] = {}
    for entry in analysis_cache.values():
        cache_status[entry.status] = cache_status.get(entry.status, 0) + 1
    return {
        "runtime": str(runtime),
        "suite": suite,
        "target_count": target_count,
        "limit": limit,
        "case_count": len(results),
        "executed_count": len(executed),
        "unique_executable_count": len(analysis_cache),
        "analyzed_executable_count": sum(1 for entry in analysis_cache.values() if entry.status == "ready"),
        "with_metadata_count": len(with_metadata),
        "runtime_field_check_count": sum(row.runtime_field_checks for row in executed),
        "runtime_field_report_count": sum(row.runtime_field_reports for row in executed),
        "executed_with_runtime_checks_count": sum(1 for row in executed if row.runtime_field_checks > 0),
        "boasan_report_count": len(reported),
        "boasan_report_rate": len(reported) / len(executed) if executed else None,
        "native_timeout_count": sum(1 for row in executed if row.native_status == "timeout"),
        "preload_timeout_count": sum(1 for row in executed if row.preload_status == "timeout"),
        "by_status": _count_by(results, "status"),
        "by_native_status": _count_by(executed, "native_status"),
        "by_preload_status": _count_by(executed, "preload_status"),
        "by_analysis_status": dict(sorted(cache_status.items())),
        "runtime_overhead": {
            "timed_case_count": len(timed),
            "median_ratio": statistics.median(ratios) if ratios else None,
            "mean_ratio": sum(ratios) / len(ratios) if ratios else None,
            "max_ratio": max(ratios) if ratios else None,
            "min_ratio": min(ratios) if ratios else None,
        },
        "reported_cases": [
            {
                "id": row.id,
                "argv": row.argv,
                "metadata_entries": row.metadata_entries,
                "preload_status": row.preload_status,
                "log": row.log[-2000:],
            }
            for row in reported[:50]
        ],
    }


def run_benign_workload(
    *,
    out_dir: str | Path,
    runtime_library: str | Path,
    limit: int | None = None,
    suite: str = "small",
    target_count: int | None = None,
    analyze_timeout: int = 120,
    run_timeout: int = 10,
    include_layout_gaps: bool = False,
) -> tuple[list[WorkloadResult], dict[str, Any]]:
    output = Path(out_dir)
    analysis_root = output / "analysis"
    metadata_root = output / "metadata"
    input_root = output / "inputs"
    output.mkdir(parents=True, exist_ok=True)
    analysis_root.mkdir(parents=True, exist_ok=True)
    metadata_root.mkdir(parents=True, exist_ok=True)

    runtime = Path(runtime_library).resolve()
    if not runtime.exists():
        raise FileNotFoundError(f"missing runtime library: {runtime}")

    specs = default_workloads(input_root, suite=suite, target_count=target_count)
    if limit is not None:
        specs = specs[:limit]

    results: list[WorkloadResult] = []
    analysis_cache: dict[str, AnalysisCacheEntry] = {}
    for index, spec in enumerate(specs, start=1):
        executable = _resolve_executable(spec.executable)
        print(f"[{index}/{len(specs)}] {spec.id}: {spec.executable}", flush=True)
        if executable is None:
            results.append(
                WorkloadResult(
                    spec.id,
                    spec.executable,
                    [spec.executable, *spec.args],
                    "missing_executable",
                    log=f"could not resolve executable {spec.executable!r}",
                )
            )
            continue

        argv = [executable, *spec.args]
        cache_entry = analysis_cache.get(executable)
        if cache_entry is None:
            cache_entry = _analyze_executable(
                executable=executable,
                analysis_root=analysis_root,
                metadata_root=metadata_root,
                analyze_timeout=analyze_timeout,
                include_layout_gaps=include_layout_gaps,
            )
            analysis_cache[executable] = cache_entry

        if cache_entry.status == "analyze_timeout":
            results.append(
                WorkloadResult(spec.id, executable, argv, "analyze_timeout", analysis_dir=cache_entry.analysis_dir, log=cache_entry.log)
            )
            continue
        if cache_entry.status == "analyze_failed":
            results.append(
                WorkloadResult(spec.id, executable, argv, "analyze_failed", analysis_dir=cache_entry.analysis_dir, log=cache_entry.log)
            )
            continue
        if cache_entry.status == "metadata_failed":
            results.append(
                WorkloadResult(
                    spec.id,
                    executable,
                    argv,
                    "metadata_failed",
                    analysis_dir=cache_entry.analysis_dir,
                    log=cache_entry.log,
                )
            )
            continue
        if cache_entry.status != "ready" or not cache_entry.metadata_path:
            results.append(
                WorkloadResult(
                    spec.id,
                    executable,
                    argv,
                    "analysis_unavailable",
                    analysis_dir=cache_entry.analysis_dir,
                    log=cache_entry.log,
                )
            )
            continue

        native_status, native_rc, native_elapsed, native_log = _run_command(
            argv,
            env=os.environ.copy(),
            timeout=run_timeout,
            stdin=spec.stdin,
        )
        env = os.environ.copy()
        env["LD_PRELOAD"] = str(runtime)
        env["BOASAN_PRELOAD_METADATA"] = str(cache_entry.metadata_path)
        env["BOASAN_OPTIONS"] = "halt_on_error=1:stats=1"
        env["BOASAN_STATS"] = "1"
        preload_status, preload_rc, preload_elapsed, preload_log = _run_command(
            argv,
            env=env,
            timeout=run_timeout,
            stdin=spec.stdin,
        )
        runtime_stats = _parse_boasan_stats(preload_log)

        results.append(
            WorkloadResult(
                spec.id,
                executable,
                argv,
                "executed",
                metadata_entries=cache_entry.metadata_entries,
                native_status=native_status,
                preload_status=preload_status,
                boasan_reported=preload_status == "boasan_reported",
                native_returncode=native_rc,
                preload_returncode=preload_rc,
                native_elapsed_sec=native_elapsed,
                preload_elapsed_sec=preload_elapsed,
                runtime_field_checks=runtime_stats["field_checks"],
                runtime_field_reports=runtime_stats["field_reports"],
                runtime_live_objects=runtime_stats["live_objects"],
                analysis_dir=cache_entry.analysis_dir,
                metadata_path=cache_entry.metadata_path,
                log=(preload_log or native_log)[-8000:],
            )
        )

    summary = _summarize(
        results,
        runtime=runtime,
        limit=limit,
        suite=suite,
        target_count=target_count,
        analysis_cache=analysis_cache,
    )
    summary["include_layout_gaps"] = include_layout_gaps
    write_json(output / "benign_workload_summary.json", summary)
    write_json(output / "benign_workload_results.json", [_result_to_dict(result) for result in results])
    write_json(output / "benign_workload_analysis_cache.json", [_entry_to_dict(entry) for entry in analysis_cache.values()])
    with (output / "benign_workload_results.jsonl").open("w", encoding="utf-8") as handle:
        for result in results:
            handle.write(json.dumps(_result_to_dict(result), sort_keys=True) + "\n")
    (output / "summary.md").write_text(render_benign_workload_md(summary), encoding="utf-8")
    return results, summary


def render_benign_workload_md(summary: dict[str, Any]) -> str:
    return "\n".join(
        [
            "# BOASan Benign Workload Replay",
            "",
            f"- Cases: `{summary.get('case_count', 0)}`",
            f"- Executed: `{summary.get('executed_count', 0)}`",
            f"- Unique executables: `{summary.get('unique_executable_count', 0)}`",
            f"- Analyzed executables: `{summary.get('analyzed_executable_count', 0)}`",
            f"- Layout-gap metadata: `{summary.get('include_layout_gaps', False)}`",
            f"- With metadata: `{summary.get('with_metadata_count', 0)}`",
            f"- Runtime field checks: `{summary.get('runtime_field_check_count', 0)}`",
            f"- Executed cases with runtime checks: `{summary.get('executed_with_runtime_checks_count', 0)}`",
            f"- BOASan reports: `{summary.get('boasan_report_count', 0)}`",
            f"- BOASan report rate: `{summary.get('boasan_report_rate')}`",
            f"- Native timeouts: `{summary.get('native_timeout_count', 0)}`",
            f"- Preload timeouts: `{summary.get('preload_timeout_count', 0)}`",
            f"- Overhead: `{summary.get('runtime_overhead', {})}`",
            f"- Native statuses: `{summary.get('by_native_status', {})}`",
            f"- Preload statuses: `{summary.get('by_preload_status', {})}`",
            f"- Analysis statuses: `{summary.get('by_analysis_status', {})}`",
            "",
        ]
    )
