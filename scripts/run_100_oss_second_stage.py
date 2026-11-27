#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import random
import string
import subprocess
import tarfile
import zipfile
from pathlib import Path


OUT = Path(os.environ.get("OUT", "/home/dragon/boasan_100_project_scan_v1"))
RUNTIME = Path(os.environ.get("BOASAN_RUNTIME", "/home/dragon/boasan/build/runtime/libboasan_rt.so"))
TIMEOUT = int(os.environ.get("RUN_TIMEOUT", "8"))
WORK = OUT / "second_stage_work"
LOGS = OUT / "second_stage_logs"


def write(path: Path, data: str | bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data, errors="replace")
    return path


def run(cmd: list[str], env: dict[str, str] | None = None, stdin: bytes | None = None) -> dict[str, object]:
    try:
        cp = subprocess.run(
            cmd,
            input=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=TIMEOUT,
            env=env,
            check=False,
        )
        return {
            "status": "ok" if cp.returncode == 0 else "nonzero",
            "returncode": cp.returncode,
            "output": cp.stdout.decode("utf-8", "replace"),
        }
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or b"") + (exc.stderr or b"")
        return {
            "status": "timeout",
            "returncode": None,
            "output": out.decode("utf-8", "replace"),
        }


def add(cases: list[tuple[str, list[str], bytes | None]], by_bin: dict[str, dict], binary: str, args: list[str], stdin: bytes | None = None) -> None:
    if binary in by_bin:
        cases.append((binary, [by_bin[binary]["path"], *args], stdin))


def prepare_cases(by_bin: dict[str, dict]) -> list[tuple[str, list[str], bytes | None]]:
    random.seed(1337)
    WORK.mkdir(parents=True, exist_ok=True)
    LOGS.mkdir(parents=True, exist_ok=True)

    text_dir = WORK / "texts"
    text_dir.mkdir(exist_ok=True)
    long_line = "A" * 4096 + "BBBB" + "C" * 4096 + "\n"
    write(text_dir / "long.txt", long_line + "hello world\n" + "abc123 xyz\n")
    write(text_dir / "utf8.txt", "alpha\n" + "é" * 2048 + "\n" + "\u2603" * 512 + "\n")
    write(text_dir / "binary.bin", bytes(range(256)) * 64)
    patterns = write(
        WORK / "patterns.txt",
        "A{1024}\n([A-Z]+)+$\n^[[:alnum:]_./-]{1,4096}$\n(abc|xyz|123){1,128}\n",
    )
    sed_script = write(
        WORK / "script.sed",
        "s/A\\{16\\}/Z/g\ns/([[:alpha:]]+)([0-9]+)/\\2-\\1/g\n/BBBB/p\n",
    )
    bash_good = write(
        WORK / "case.sh",
        "#!/usr/bin/env bash\n"
        "set -u\n"
        f"a=\"{'A' * 4096}\"\n"
        "printf '%s\\n' \"${a:0:4}\"\n"
        "case $a in A*) :;; esac\n",
    )
    bash_parse = write(
        WORK / "parse_only.sh",
        f"function f(){{ local x=\"$(printf '%s' {'B' * 2048})\"; echo ${{#x}}; }}\nf\n",
    )
    bc_file = write(WORK / "case.bc", "scale=32\n" + "+".join(str(i) for i in range(300)) + "\nquit\n")
    c_file = write(
        WORK / "case.c",
        "#define X0 0\n" + "\n".join(f"#define X{i} X{i - 1}+{i}" for i in range(1, 500)) + "\nint x = X499;\n",
    )
    scanner_l = write(WORK / "scanner.l", "%option noyywrap\n%%\n[A-Za-z0-9_]+  ECHO;\n. ;\n%%\n")
    grammar_y = write(
        WORK / "grammar.y",
        "%token NUM\n%%\nexpr: NUM | expr expr '+' ;\n%%\n"
        "int yylex(void){return 0;} void yyerror(const char*s){} int main(){return yyparse();}\n",
    )
    ed_input = write(WORK / "ed_input.txt", "hello\nworld\n")
    ed_script = ("1,$s/o/" + "O" * 200 + "/g\n,p\nQ\n").encode()

    zip_good = WORK / "case.zip"
    with zipfile.ZipFile(zip_good, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("long-name-" + "A" * 128 + ".txt", long_line)
    zip_bad = write(WORK / "bad.zip", b"PK\x03\x04" + os.urandom(4096))
    tar_good = WORK / "case.tar"
    with tarfile.open(tar_good, "w") as tf:
        payload = write(WORK / "payload.txt", long_line)
        tf.add(payload, arcname="payload.txt")
    tar_bad = write(WORK / "bad.tar", os.urandom(8192))
    zst_bad = write(WORK / "bad.zst", b"\x28\xb5\x2f\xfd" + os.urandom(8192))
    cpio_bad = write(WORK / "bad.cpio", b"070701" + b"0" * 100 + os.urandom(2048))

    cases: list[tuple[str, list[str], bytes | None]] = []
    add(cases, by_bin, "rg", ["-a", "-n", "-f", str(patterns), str(text_dir)])
    add(cases, by_bin, "rg", ["-a", "([A-Z]+)+$", str(text_dir / "long.txt")])
    add(cases, by_bin, "grep", ["-aE", "-f", str(patterns), str(text_dir / "long.txt")])
    add(cases, by_bin, "grep", ["-aP", "(A+)+B", str(text_dir / "long.txt")])
    add(cases, by_bin, "sed", ["-E", "-f", str(sed_script), str(text_dir / "long.txt")])
    add(cases, by_bin, "bash", ["-n", str(bash_parse)])
    add(cases, by_bin, "bash", [str(bash_good)])
    add(cases, by_bin, "bc", [str(bc_file)])
    add(cases, by_bin, "ed", ["-s", str(ed_input)], ed_script)
    add(cases, by_bin, "x86_64-linux-gnu-cpp-15", [str(c_file)])
    add(cases, by_bin, "flex", ["-o", str(WORK / "lex.yy.c"), str(scanner_l)])
    add(cases, by_bin, "bison", ["-o", str(WORK / "grammar.tab.c"), str(grammar_y)])
    add(cases, by_bin, "tar", ["-tf", str(tar_good)])
    add(cases, by_bin, "tar", ["-tf", str(tar_bad)])
    add(cases, by_bin, "zip", ["-T", str(zip_good)])
    add(cases, by_bin, "zip", ["-T", str(zip_bad)])
    add(cases, by_bin, "funzip", [str(zip_good)])
    add(cases, by_bin, "funzip", [str(zip_bad)])
    add(cases, by_bin, "pzstd", ["-d", "-c", str(zst_bad)])
    add(cases, by_bin, "cpio", ["-it"], cpio_bad.read_bytes())
    add(cases, by_bin, "3cpio", ["-it"], cpio_bad.read_bytes())
    add(cases, by_bin, "xml2pmx", [str(text_dir / "long.txt")])
    add(cases, by_bin, "wget", ["--spider", "file://" + str(text_dir / "long.txt")])

    for i in range(10):
        data = "".join(random.choice(string.ascii_letters + string.digits + "_./-[]{}()") for _ in range(4096)) + "\n"
        candidate = write(WORK / f"rand_{i}.txt", data)
        add(cases, by_bin, "rg", ["-a", "[A-Za-z0-9_./-]+", str(candidate)])
        add(cases, by_bin, "grep", ["-aE", "([[:alnum:]_./-]+)+", str(candidate)])
    return cases


def main() -> int:
    rows = json.loads((OUT / "results.json").read_text())
    by_bin = {
        Path(row["path"]).name: row
        for row in rows
        if row.get("metadata_entries", 0) > 0 and row.get("metadata_path")
    }
    cases = prepare_cases(by_bin)
    results = []
    for index, (binary, cmd, stdin) in enumerate(cases, 1):
        meta = by_bin[binary]["metadata_path"]
        env = os.environ.copy()
        env["LD_PRELOAD"] = str(RUNTIME)
        env["BOASAN_PRELOAD_METADATA"] = meta
        env["BOASAN_OPTIONS"] = "halt_on_error=0"
        native = run(cmd, stdin=stdin)
        boasan = run(cmd, env=env, stdin=stdin)
        (LOGS / f"case_{index:03d}_{binary}.native.log").write_text(str(native["output"])[-12000:])
        (LOGS / f"case_{index:03d}_{binary}.boasan.log").write_text(str(boasan["output"])[-12000:])
        reported = "BOASan: intra-object overflow" in str(boasan["output"])
        row = {
            "index": index,
            "binary": binary,
            "source_package": by_bin[binary]["source_package"],
            "command": cmd,
            "metadata_path": meta,
            "native_status": native["status"],
            "native_returncode": native["returncode"],
            "boasan_status": boasan["status"],
            "boasan_returncode": boasan["returncode"],
            "boasan_reported": reported,
            "status_mismatch": native["returncode"] != boasan["returncode"],
            "boasan_log_tail": str(boasan["output"])[-4000:] if reported else "",
        }
        results.append(row)
        print(f"[{index}/{len(cases)}] {binary}: native={native['status']} boasan={boasan['status']} report={reported}", flush=True)

    summary = {
        "case_count": len(results),
        "runtime_reports": sum(1 for item in results if item["boasan_reported"]),
        "status_mismatches": sum(1 for item in results if item["status_mismatch"]),
        "binaries": sorted({item["binary"] for item in results}),
    }
    (OUT / "second_stage_results.json").write_text(json.dumps(results, indent=2, sort_keys=True))
    (OUT / "second_stage_summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True))
    lines = ["# BOASan 100-Project Second-Stage Runtime Workloads", "", "| Metric | Value |", "| --- | ---: |"]
    for key, value in summary.items():
        lines.append(f"| {key} | {len(value) if isinstance(value, list) else value} |")
    lines.append("")
    if summary["runtime_reports"]:
        lines.extend(["| Binary | Command | Native rc | BOASan rc |", "| --- | --- | ---: | ---: |"])
        for item in results:
            if item["boasan_reported"]:
                command = " ".join(item["command"])
                lines.append(f"| {item['binary']} | `{command}` | {item['native_returncode']} | {item['boasan_returncode']} |")
    else:
        lines.append("No BOASan runtime reports were observed in second-stage workloads.")
    (OUT / "second_stage_summary.md").write_text("\n".join(lines) + "\n")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
