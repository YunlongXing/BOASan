from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .backends.preload_metadata_backend import generate_preload_metadata
from .backends.trap_backend import apply_trap_patch
from .metadata import read_json, write_json
from .source_instrumentation import RUNTIME_DIR, instrument_source_text


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SOURCE_EXTENSIONS = {".c"}
BOASAN_REPORT = "BOASan: intra-object overflow"
ASAN_REPORT = "ERROR: AddressSanitizer"


@dataclass(frozen=True)
class TrueCaseSpec:
    id: str
    title: str
    operation: str
    access_pattern: str
    expected_bug: bool
    source_body: str
    field_size: int = 16
    field_offset: int = 0
    object_size: int = 20
    expected_asan: bool = False
    expected_boasan_preload: bool = True
    expected_source_oracle: bool = True


@dataclass
class ExperimentResult:
    id: str
    expected_bug: bool
    operation: str
    access_pattern: str
    normal_binary: str | None = None
    asan_binary: str | None = None
    source_oracle_binary: str | None = None
    compile_status: str = "pending"
    compile_log: str = ""
    boasan_preload_status: str = "not_run"
    boasan_preload_reported: bool = False
    boasan_preload_returncode: int | None = None
    boasan_preload_log: str = ""
    boasan_preload_metadata: str | None = None
    boasan_preload_metadata_entries: int = 0
    boasan_trap_status: str = "not_run"
    boasan_trap_reported: bool = False
    boasan_trap_returncode: int | None = None
    boasan_trap_log: str = ""
    trap_patch_count: int = 0
    trap_binary: str | None = None
    trap_metadata: str | None = None
    trap_layout_metadata: str | None = None
    trap_layout_metadata_entries: int = 0
    trap_analysis_dir: str | None = None
    source_oracle_status: str = "not_run"
    source_oracle_reported: bool = False
    source_oracle_returncode: int | None = None
    source_oracle_log: str = ""
    asan_status: str = "not_run"
    asan_reported: bool = False
    asan_returncode: int | None = None
    asan_log: str = ""
    transformed_source: str | None = None
    inserted_source_checks: int = 0


def _case_source(body: str, *, field_size: int) -> str:
    return f"""#include <stddef.h>
#include <stdlib.h>
#include <string.h>

typedef struct Packet {{
    char header[{field_size}];
    int flag;
}} Packet;

static volatile int g_sink;

__attribute__((noinline))
static void run_case(void) {{
    Packet *p = (Packet *)malloc(sizeof(Packet));
    if (p == NULL) {{
        abort();
    }}
    p->flag = 0x12345678;
{body}
    g_sink += p->flag;
    free(p);
}}

int main(void) {{
    run_case();
    return 0;
}}
"""


DEFAULT_FIELD_SIZES = (8, 12, 16, 20, 24, 28, 32, 40, 48, 64)
OPERATIONS = ("memset", "memcpy", "memmove", "strncpy", "strcpy", "loop")


def _source_literal(length: int, *, alphabet: str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") -> str:
    chars = [alphabet[index % len(alphabet)] for index in range(length)]
    return '"' + "".join(chars) + '"'


def _operation_body(operation: str, field_size: int, access_size: int) -> tuple[str, str]:
    if operation == "memset":
        return "bulk", f"    memset(p->header, 'A', {access_size});\n"
    if operation == "memcpy":
        return "bulk", (
            f"    char src[{access_size}];\n"
            "    memset(src, 'B', sizeof(src));\n"
            "    memcpy(p->header, src, sizeof(src));\n"
        )
    if operation == "memmove":
        return "bulk", (
            f"    char src[{access_size}];\n"
            "    memset(src, 'C', sizeof(src));\n"
            "    memmove(p->header, src, sizeof(src));\n"
        )
    if operation == "strncpy":
        return "string", (
            f"    const char *src = {_source_literal(max(access_size + 4, field_size + 4))};\n"
            f"    strncpy(p->header, src, {access_size});\n"
        )
    if operation == "strcpy":
        string_len = max(0, access_size - 1)
        return "string", f"    strcpy(p->header, {_source_literal(string_len)});\n"
    if operation == "loop":
        return "indexed", (
            f"    for (int i = 0; i < {access_size}; ++i) {{\n"
            "        p->header[i] = 'D';\n"
            "    }\n"
        )
    raise ValueError(f"unsupported operation {operation}")


def _default_field_sizes_for_count(case_count: int) -> list[int]:
    if case_count <= len(OPERATIONS) * 2 * len(DEFAULT_FIELD_SIZES):
        return list(DEFAULT_FIELD_SIZES)
    sizes = list(DEFAULT_FIELD_SIZES)
    next_size = sizes[-1] + 16
    while len(sizes) * len(OPERATIONS) * 2 < case_count:
        sizes.append(next_size)
        next_size += 16
    return sizes


def generate_true_cases(case_count: int = 120, field_sizes: list[int] | None = None) -> list[TrueCaseSpec]:
    if case_count <= 0:
        return []
    sizes = field_sizes or _default_field_sizes_for_count(case_count)
    cases: list[TrueCaseSpec] = []
    for field_size in sizes:
        object_size = field_size + 4
        overflow = min(4, max(1, object_size - field_size))
        for operation in OPERATIONS:
            positive_access_size = field_size + overflow
            negative_access_size = field_size if operation != "strcpy" else field_size
            pattern, positive_body = _operation_body(operation, field_size, positive_access_size)
            _, negative_body = _operation_body(operation, field_size, negative_access_size)
            field_tag = f"f{field_size:03d}"
            cases.append(
                TrueCaseSpec(
                    id=f"heap_{field_tag}_{operation}_overflow",
                    title=f"{operation} writes {positive_access_size} bytes into header[{field_size}]",
                    operation=operation,
                    access_pattern=pattern,
                    expected_bug=True,
                    source_body=positive_body,
                    field_size=field_size,
                    object_size=object_size,
                    expected_boasan_preload=pattern != "indexed",
                )
            )
            cases.append(
                TrueCaseSpec(
                    id=f"heap_{field_tag}_{operation}_no_bug",
                    title=f"{operation} stays within header[{field_size}]",
                    operation=operation,
                    access_pattern=pattern,
                    expected_bug=False,
                    source_body=negative_body,
                    field_size=field_size,
                    object_size=object_size,
                    expected_boasan_preload=False,
                )
            )
            if len(cases) >= case_count:
                return cases[:case_count]
    return cases[:case_count]


def default_true_cases() -> list[TrueCaseSpec]:
    return generate_true_cases(12, [16])


def write_true_intraobject_suite(out_dir: str | Path, *, case_count: int = 120, field_sizes: list[int] | None = None) -> dict[str, Any]:
    output = Path(out_dir)
    source_dir = output / "src"
    source_dir.mkdir(parents=True, exist_ok=True)

    cases: list[dict[str, Any]] = []
    layout_lines: dict[tuple[int, int, int], str] = {}
    for spec in generate_true_cases(case_count, field_sizes):
        source_path = source_dir / f"{spec.id}.c"
        source_path.write_text(_case_source(spec.source_body, field_size=spec.field_size), encoding="utf-8")
        layout_lines[(spec.object_size, spec.field_offset, spec.field_size)] = (
            f"{spec.object_size} {spec.field_offset} {spec.field_size} 3 100\n"
        )
        cases.append(
            {
                "id": spec.id,
                "title": spec.title,
                "operation": spec.operation,
                "access_pattern": spec.access_pattern,
                "expected_bug": spec.expected_bug,
                "expected_asan": spec.expected_asan,
                "expected_boasan_preload": spec.expected_boasan_preload,
                "expected_source_oracle": spec.expected_source_oracle,
                "source": source_path.relative_to(output).as_posix(),
                "object_type": "Packet",
                "object_size": spec.object_size,
                "field_name": "header",
                "field_offset": spec.field_offset,
                "field_size": spec.field_size,
                "bug_class": "true intra-object field overflow" if spec.expected_bug else "negative control",
            }
        )

    metadata = output / "boasan_preload.meta"
    metadata.write_text(
        "# object_size field_offset field_size kind confidence\n" + "".join(layout_lines[key] for key in sorted(layout_lines)),
        encoding="utf-8",
    )
    manifest = {
        "name": "boasan-true-intraobject-parametric",
        "description": "Parametric synthetic true intra-object heap field overflow benchmark.",
        "metadata_format": "object_size field_offset field_size kind confidence",
        "preload_metadata": metadata.relative_to(output).as_posix(),
        "generator": {
            "case_count": len(cases),
            "field_sizes": sorted({case["field_size"] for case in cases}),
            "operations": sorted({case["operation"] for case in cases}),
        },
        "cases": cases,
    }
    write_json(output / "manifest.json", manifest)
    (output / "README.md").write_text(render_suite_readme(manifest), encoding="utf-8")
    return manifest


def render_suite_readme(manifest: dict[str, Any]) -> str:
    lines = [
        "# BOASan True Intra-Object Benchmark",
        "",
        "All positive cases write past `Packet.header[N]` into adjacent field `flag` while staying inside `sizeof(Packet)`.",
        "They are intended to be missed by object-boundary ASan and detected by BOASan field-sensitive checks.",
        f"Generated cases: `{len(manifest.get('cases', []))}`.",
        "",
        "## Cases",
        "",
    ]
    for case in manifest.get("cases", []):
        expected = "bug" if case.get("expected_bug") else "no bug"
        lines.append(f"- `{case['id']}`: {expected}, `{case['operation']}`, `{case['access_pattern']}`")
    lines.append("")
    return "\n".join(lines)


def _run(cmd: list[str], *, timeout: int, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
        env=env,
    )


def _compile(
    source: Path,
    output: Path,
    *,
    cc: str,
    asan: bool = False,
    extra_sources: list[Path] | None = None,
    timeout: int,
) -> tuple[bool, list[str], str]:
    output.parent.mkdir(parents=True, exist_ok=True)
    flags = [
        "-O0",
        "-g",
        "-w",
        "-fno-pie",
        "-no-pie",
        "-fno-omit-frame-pointer",
        "-fno-stack-protector",
        "-fno-builtin-memcpy",
        "-fno-builtin-memmove",
        "-fno-builtin-memset",
        "-fno-builtin-strcpy",
        "-fno-builtin-strncpy",
        "-U_FORTIFY_SOURCE",
        "-D_FORTIFY_SOURCE=0",
    ]
    if asan:
        flags.extend(["-fsanitize=address"])
    sources = [source] + list(extra_sources or [])
    cmd = [cc, *flags, "-I", str(RUNTIME_DIR), *[str(item) for item in sources], "-pthread", "-ldl", "-o", str(output)]
    try:
        completed = _run(cmd, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        output_text = (exc.stdout or "") + (exc.stderr or "")
        return False, cmd, output_text
    return completed.returncode == 0, cmd, completed.stdout


def _build_preload_runtime(out_dir: Path, *, cc: str, timeout: int) -> tuple[bool, Path, list[str], str]:
    library = out_dir / "libboasan_rt_preload.so"
    cmd = [
        cc,
        "-O2",
        "-g",
        "-fPIC",
        "-shared",
        "-pthread",
        "-I",
        str(RUNTIME_DIR),
        str(RUNTIME_DIR / "boasan_rt.c"),
        "-ldl",
        "-o",
        str(library),
    ]
    try:
        completed = _run(cmd, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        output_text = (exc.stdout or "") + (exc.stderr or "")
        return False, library, cmd, output_text
    return completed.returncode == 0, library, cmd, completed.stdout


def _run_binary(
    binary: Path,
    *,
    timeout: int,
    env: dict[str, str] | None = None,
    report_marker: str,
) -> tuple[str, int | None, str, bool]:
    try:
        completed = _run([str(binary)], timeout=timeout, env=env)
    except subprocess.TimeoutExpired as exc:
        output_text = (exc.stdout or "") + (exc.stderr or "")
        return "timeout", None, output_text, report_marker in output_text
    reported = report_marker in completed.stdout
    if reported:
        return "reported", completed.returncode, completed.stdout, True
    if completed.returncode == 0:
        return "clean", completed.returncode, completed.stdout, False
    return "failed_without_report", completed.returncode, completed.stdout, False


def _source_oracle_binary(
    case: dict[str, Any],
    suite_dir: Path,
    build_dir: Path,
    *,
    cc: str,
    timeout: int,
) -> tuple[bool, Path | None, str | None, int, list[str], str]:
    source = suite_dir / str(case["source"])
    transformed, info = instrument_source_text(source.read_text(encoding="utf-8"), relative_path=str(case["source"]))
    transformed_path = build_dir / "source_oracle_src" / f"{case['id']}.c"
    transformed_path.parent.mkdir(parents=True, exist_ok=True)
    transformed_path.write_text(transformed, encoding="utf-8")
    binary = build_dir / "source_oracle" / str(case["id"])
    ok, cmd, log = _compile(
        transformed_path,
        binary,
        cc=cc,
        extra_sources=[RUNTIME_DIR / "boasan_rt.c"],
        timeout=timeout,
    )
    return ok, binary if ok else None, str(transformed_path), info.inserted_checks, cmd, log


def _analyze_for_trap(binary: Path, analysis_dir: Path, *, timeout: int) -> tuple[bool, list[str], str]:
    cmd = [
        sys.executable,
        "-m",
        "boasan.cli",
        "analyze",
        str(binary),
        "--out",
        str(analysis_dir),
        "--no-analysis-budget",
    ]
    try:
        completed = _run(cmd, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        output_text = (exc.stdout or "") + (exc.stderr or "")
        return False, cmd, output_text
    return completed.returncode == 0, cmd, completed.stdout


def _result_to_dict(result: ExperimentResult) -> dict[str, Any]:
    return result.__dict__.copy()


def _metric_block(results: list[ExperimentResult], attr: str) -> dict[str, Any]:
    positives = [item for item in results if item.expected_bug]
    negatives = [item for item in results if not item.expected_bug]
    true_positive = sum(1 for item in positives if bool(getattr(item, attr)))
    false_negative = len(positives) - true_positive
    false_positive = sum(1 for item in negatives if bool(getattr(item, attr)))
    true_negative = len(negatives) - false_positive
    return {
        "positive_count": len(positives),
        "negative_count": len(negatives),
        "true_positive": true_positive,
        "false_negative": false_negative,
        "false_positive": false_positive,
        "true_negative": true_negative,
        "recall": true_positive / len(positives) if positives else None,
        "false_positive_rate": false_positive / len(negatives) if negatives else None,
    }


def _pattern_breakdown(results: list[ExperimentResult], attr: str) -> dict[str, dict[str, Any]]:
    patterns = sorted({item.access_pattern for item in results})
    return {
        pattern: _metric_block([item for item in results if item.access_pattern == pattern], attr)
        for pattern in patterns
    }


def summarize_experiment(results: list[ExperimentResult]) -> dict[str, Any]:
    return {
        "case_count": len(results),
        "bug_count": sum(1 for item in results if item.expected_bug),
        "negative_count": sum(1 for item in results if not item.expected_bug),
        "asan": _metric_block(results, "asan_reported"),
        "boasan_preload": _metric_block(results, "boasan_preload_reported"),
        "boasan_trap_patch": _metric_block(results, "boasan_trap_reported"),
        "source_oracle": _metric_block(results, "source_oracle_reported"),
        "by_pattern": {
            "asan": _pattern_breakdown(results, "asan_reported"),
            "boasan_preload": _pattern_breakdown(results, "boasan_preload_reported"),
            "boasan_trap_patch": _pattern_breakdown(results, "boasan_trap_reported"),
            "source_oracle": _pattern_breakdown(results, "source_oracle_reported"),
        },
        "status_counts": {
            "boasan_preload": _count_status(results, "boasan_preload_status"),
            "boasan_trap_patch": _count_status(results, "boasan_trap_status"),
            "source_oracle": _count_status(results, "source_oracle_status"),
            "asan": _count_status(results, "asan_status"),
        },
        "total_trap_patches": sum(item.trap_patch_count for item in results),
        "notes": [
            "BOASan preload is a minimal binary runtime backend for bulk/string APIs using sidecar field metadata.",
            "BOASan trap patch is a minimal instruction-level backend for supported indexed immediate/register stores.",
            "Source_oracle gives upper-bound runtime behavior for source-assisted field checks.",
            "ASan is expected to miss these positive cases because each write remains inside the allocation object.",
        ],
    }


def _count_status(results: list[ExperimentResult], attr: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in results:
        value = str(getattr(item, attr))
        counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items()))


def render_experiment_md(summary: dict[str, Any], results: list[ExperimentResult]) -> str:
    lines = [
        "# BOASan True Intra-Object Experiment",
        "",
        "## Summary",
        "",
        f"- Cases: `{summary['case_count']}`",
        f"- Bug cases: `{summary['bug_count']}`",
        f"- Negative controls: `{summary['negative_count']}`",
        "",
        "## Metrics",
        "",
    ]
    for tool in ("asan", "boasan_preload", "boasan_trap_patch", "source_oracle"):
        block = summary[tool]
        recall = block["recall"]
        fpr = block["false_positive_rate"]
        lines.append(
            f"- `{tool}`: TP=`{block['true_positive']}` FN=`{block['false_negative']}` "
            f"FP=`{block['false_positive']}` TN=`{block['true_negative']}` "
            f"recall=`{recall:.3f}` FPR=`{fpr:.3f}`"
        )
    lines.extend(["", "## By Pattern", ""])
    for tool, patterns in summary["by_pattern"].items():
        for pattern, block in patterns.items():
            recall = block["recall"]
            fpr = block["false_positive_rate"]
            recall_text = "n/a" if recall is None else f"{recall:.3f}"
            fpr_text = "n/a" if fpr is None else f"{fpr:.3f}"
            lines.append(
                f"- `{tool}` `{pattern}`: TP=`{block['true_positive']}` "
                f"FN=`{block['false_negative']}` FP=`{block['false_positive']}` "
                f"TN=`{block['true_negative']}` recall=`{recall_text}` FPR=`{fpr_text}`"
            )
    lines.extend(["", "## Cases", ""])
    for result in results:
        lines.append(
            f"- `{result.id}` bug=`{result.expected_bug}` pattern=`{result.access_pattern}` "
            f"ASan=`{result.asan_status}` preload=`{result.boasan_preload_status}` "
            f"trap=`{result.boasan_trap_status}` "
            f"oracle=`{result.source_oracle_status}`"
        )
    lines.append("")
    return "\n".join(lines)


def run_true_intraobject_experiment(
    suite_dir: str | Path,
    out_dir: str | Path,
    *,
    cc: str = "cc",
    compile_timeout: int = 60,
    run_timeout: int = 20,
    keep_build: bool = True,
) -> tuple[list[ExperimentResult], dict[str, Any]]:
    suite = Path(suite_dir).resolve()
    output = Path(out_dir)
    build = output / "build"
    output.mkdir(parents=True, exist_ok=True)
    build.mkdir(parents=True, exist_ok=True)

    manifest = read_json(suite / "manifest.json")
    runtime_ok, runtime_library, runtime_cmd, runtime_log = _build_preload_runtime(build, cc=cc, timeout=compile_timeout)
    if not runtime_ok:
        raise RuntimeError(f"failed to build BOASan preload runtime: {' '.join(runtime_cmd)}\n{runtime_log}")

    results: list[ExperimentResult] = []
    for case in manifest.get("cases", []):
        source = suite / str(case["source"])
        result = ExperimentResult(
            id=str(case["id"]),
            expected_bug=bool(case["expected_bug"]),
            operation=str(case["operation"]),
            access_pattern=str(case["access_pattern"]),
        )
        normal_binary = build / "normal" / str(case["id"])
        ok, normal_cmd, normal_log = _compile(source, normal_binary, cc=cc, timeout=compile_timeout)
        result.compile_log += f"$ {' '.join(normal_cmd)}\n{normal_log}"
        if not ok:
            result.compile_status = "normal_compile_failed"
            results.append(result)
            continue
        result.normal_binary = str(normal_binary)
        result.compile_status = "compiled"

        analysis_dir = build / "trap_analysis" / str(case["id"])
        analysis_ok, analysis_cmd, analysis_log = _analyze_for_trap(normal_binary, analysis_dir, timeout=compile_timeout)
        result.compile_log += f"\n$ {' '.join(analysis_cmd)}\n{analysis_log}"
        result.trap_analysis_dir = str(analysis_dir)

        preload_metadata = build / "preload_metadata" / f"{case['id']}.meta"
        preload_summary = build / "preload_metadata" / f"{case['id']}.json"
        trap_layout_metadata = build / "trap_layout_metadata" / f"{case['id']}.meta"
        trap_layout_summary = build / "trap_layout_metadata" / f"{case['id']}.json"
        if analysis_ok:
            try:
                preload_result = generate_preload_metadata(
                    analysis_dir,
                    preload_metadata,
                    preload_summary,
                    require_bulk_string_evidence=True,
                )
                result.boasan_preload_metadata = preload_result.metadata_path
                result.boasan_preload_metadata_entries = preload_result.entry_count
                trap_layout_result = generate_preload_metadata(
                    analysis_dir,
                    trap_layout_metadata,
                    trap_layout_summary,
                    require_bulk_string_evidence=False,
                )
                result.trap_layout_metadata = trap_layout_result.metadata_path
                result.trap_layout_metadata_entries = trap_layout_result.entry_count
            except Exception as exc:
                result.boasan_preload_status = "metadata_failed"
                result.boasan_preload_log = str(exc)
        else:
            result.boasan_preload_status = "analyze_failed"
            result.boasan_preload_log = analysis_log[-12000:]

        if result.boasan_preload_metadata_entries > 0 and result.boasan_preload_metadata is not None:
            env = os.environ.copy()
            env["LD_PRELOAD"] = str(runtime_library)
            env["BOASAN_PRELOAD_METADATA"] = result.boasan_preload_metadata
            env["BOASAN_OPTIONS"] = "halt_on_error=1"
            status, returncode, log, reported = _run_binary(
                normal_binary,
                timeout=run_timeout,
                env=env,
                report_marker=BOASAN_REPORT,
            )
            result.boasan_preload_status = status
            result.boasan_preload_returncode = returncode
            result.boasan_preload_log = log[-12000:]
            result.boasan_preload_reported = reported
        elif result.boasan_preload_status == "not_run":
            result.boasan_preload_status = "metadata_empty"

        trap_binary = build / "trap_patch" / str(case["id"])
        trap_metadata = build / "trap_metadata" / f"{case['id']}.trap"
        if analysis_ok:
            try:
                patch_result = apply_trap_patch(normal_binary, analysis_dir, trap_binary, trap_metadata)
                result.trap_patch_count = patch_result.patch_count
                result.trap_binary = str(trap_binary)
                result.trap_metadata = str(trap_metadata)
                trap_env = os.environ.copy()
                trap_env["LD_PRELOAD"] = str(runtime_library)
                if result.trap_layout_metadata is not None:
                    trap_env["BOASAN_PRELOAD_METADATA"] = result.trap_layout_metadata
                trap_env["BOASAN_TRAP_METADATA"] = str(trap_metadata)
                trap_env["BOASAN_OPTIONS"] = "halt_on_error=1"
                status, returncode, log, reported = _run_binary(
                    trap_binary,
                    timeout=run_timeout,
                    env=trap_env,
                    report_marker=BOASAN_REPORT,
                )
                result.boasan_trap_status = status
                result.boasan_trap_returncode = returncode
                result.boasan_trap_log = log[-12000:]
                result.boasan_trap_reported = reported
            except Exception as exc:
                result.boasan_trap_status = "patch_failed"
                result.boasan_trap_log = str(exc)
        else:
            result.boasan_trap_status = "analyze_failed"
            result.boasan_trap_log = analysis_log[-12000:]

        asan_binary = build / "asan" / str(case["id"])
        ok, asan_cmd, asan_log = _compile(source, asan_binary, cc=cc, asan=True, timeout=compile_timeout)
        result.compile_log += f"\n$ {' '.join(asan_cmd)}\n{asan_log}"
        if ok:
            result.asan_binary = str(asan_binary)
            asan_env = os.environ.copy()
            asan_env["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1:abort_on_error=1"
            status, returncode, log, reported = _run_binary(
                asan_binary,
                timeout=run_timeout,
                env=asan_env,
                report_marker=ASAN_REPORT,
            )
            result.asan_status = status
            result.asan_returncode = returncode
            result.asan_log = log[-12000:]
            result.asan_reported = reported
        else:
            result.asan_status = "compile_failed"
            result.asan_log = asan_log[-12000:]

        ok, source_binary, transformed_path, check_count, source_cmd, source_log = _source_oracle_binary(
            case,
            suite,
            build,
            cc=cc,
            timeout=compile_timeout,
        )
        result.compile_log += f"\n$ {' '.join(source_cmd)}\n{source_log}"
        result.transformed_source = transformed_path
        result.inserted_source_checks = check_count
        if ok and source_binary is not None:
            result.source_oracle_binary = str(source_binary)
            source_env = os.environ.copy()
            source_env["BOASAN_OPTIONS"] = "halt_on_error=1"
            status, returncode, log, reported = _run_binary(
                source_binary,
                timeout=run_timeout,
                env=source_env,
                report_marker=BOASAN_REPORT,
            )
            result.source_oracle_status = status
            result.source_oracle_returncode = returncode
            result.source_oracle_log = log[-12000:]
            result.source_oracle_reported = reported
        else:
            result.source_oracle_status = "compile_failed"
            result.source_oracle_log = source_log[-12000:]

        results.append(result)

    summary = summarize_experiment(results)
    write_json(output / "experiment_summary.json", summary)
    write_json(output / "experiment_results.json", [_result_to_dict(item) for item in results])
    with (output / "experiment_results.jsonl").open("w", encoding="utf-8") as handle:
        for result in results:
            handle.write(json.dumps(_result_to_dict(result), sort_keys=True) + "\n")
    (output / "summary.md").write_text(render_experiment_md(summary, results), encoding="utf-8")
    if not keep_build:
        shutil.rmtree(build, ignore_errors=True)
    return results, summary
