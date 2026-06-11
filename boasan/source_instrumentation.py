from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .juliet_batch import (
    SOURCE_EXTENSIONS,
    _compiler_for,
    _has_cxx_source,
    _load_manifest,
    _safe_name,
    _select_cwe122_cwe805_heap_struct,
)
from .metadata import write_json


PROJECT_ROOT = Path(__file__).resolve().parents[1]
RUNTIME_DIR = PROJECT_ROOT / "runtime"


@dataclass(frozen=True)
class ArrayFieldInfo:
    struct_type: str
    name: str
    count_expr: str


@dataclass
class StructInfo:
    primary_type: str
    type_names: set[str]
    array_fields: dict[str, ArrayFieldInfo] = field(default_factory=dict)


@dataclass
class InstrumentationEdit:
    source: str
    line: int
    kind: str
    expression: str
    site: str


@dataclass
class InstrumentedSource:
    relative_path: str
    output_path: str
    inserted_checks: int
    inserted_registrations: int
    edits: list[InstrumentationEdit] = field(default_factory=list)


@dataclass
class SourceRuntimeCaseResult:
    id: str
    primary_file: str
    source_files: list[str]
    language: str
    flow_variant: str | None
    sink_apis: list[str]
    status: str
    binary: str | None = None
    transformed_sources: list[str] = field(default_factory=list)
    inserted_checks: int = 0
    inserted_registrations: int = 0
    compile_command: list[str] = field(default_factory=list)
    compile_log: str = ""
    run_command: list[str] = field(default_factory=list)
    run_returncode: int | None = None
    run_log: str = ""
    boasan_reported: bool = False


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="ignore")


def _run(cmd: list[str], *, timeout: int = 120, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
        env=env,
    )


def _dataclass_to_dict(value: Any) -> Any:
    if hasattr(value, "__dataclass_fields__"):
        return {
            key: _dataclass_to_dict(item)
            for key, item in value.__dict__.items()
        }
    if isinstance(value, list):
        return [_dataclass_to_dict(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _dataclass_to_dict(item) for key, item in value.items()}
    return value


STRUCT_TYPEDEF_RE = re.compile(
    r"\btypedef\s+(?P<kind>struct|class)\s+(?P<tag>[A-Za-z_]\w*)?\s*"
    r"\{(?P<body>.*?)\}\s*(?P<alias>[A-Za-z_]\w*)\s*;",
    re.DOTALL,
)
PLAIN_STRUCT_RE = re.compile(
    r"\b(?P<kind>struct|class)\s+(?P<tag>[A-Za-z_]\w*)\s*\{(?P<body>.*?)\}\s*;",
    re.DOTALL,
)
ARRAY_FIELD_RE = re.compile(
    r"(?:^|;)\s*"
    r"(?P<type>(?:const\s+|volatile\s+|signed\s+|unsigned\s+|long\s+|short\s+|"
    r"char\s+|wchar_t\s+|int\s+|float\s+|double\s+|size_t\s+|"
    r"u?int\d+_t\s+|[A-Za-z_]\w*\s+|\*)+?)"
    r"(?P<name>[A-Za-z_]\w*)\s*\[\s*(?P<count>[^\]]+)\s*\]\s*;",
    re.MULTILINE,
)
POINTER_DECL_RE = re.compile(
    r"\b(?P<type>(?:struct\s+)?[A-Za-z_]\w*)\s*\*\s*(?P<var>[A-Za-z_]\w*)\b"
)
MALLOC_RE = re.compile(
    r"\b(?P<var>[A-Za-z_]\w*)\s*=\s*(?:\([^;]*?\)\s*)?"
    r"(?P<api>malloc|calloc|realloc)\s*\((?P<args>.*)\)\s*;"
)
INLINE_MALLOC_RE = re.compile(
    r"\b(?P<type>(?:struct\s+)?[A-Za-z_]\w*)\s*\*\s*(?P<var>[A-Za-z_]\w*)\s*="
    r"\s*(?:\([^;]*?\)\s*)?(?P<api>malloc|calloc|realloc)\s*\((?P<args>.*)\)\s*;"
)
NEW_ARRAY_RE = re.compile(
    r"\b(?P<var>[A-Za-z_]\w*)\s*=\s*new\s+(?P<type>[A-Za-z_]\w*)\s*\[\s*(?P<count>[^\]]+)\s*\]\s*;"
)
ALLOC_CAST_TYPE_RE = re.compile(
    r"\(\s*(?P<type>(?:struct\s+)?[A-Za-z_]\w*)\s*\*\s*\)\s*"
    r"(?:malloc|calloc|realloc)\s*\("
)
FIELD_SUBSCRIPT_RE = re.compile(
    r"(?P<ptr>[A-Za-z_]\w*)\s*->\s*(?P<field>[A-Za-z_]\w*)\s*\[\s*(?P<index>[^\]]+)\s*\]"
)
OBJECT_SUBSCRIPT_WRITE_RE = re.compile(
    r"(?P<var>[A-Za-z_]\w*)\s*\[\s*(?P<index>[^\]]+)\s*\]\s*(?:[+\-*/%&|^]?=|\+\+|--)"
)
MEMORY_CALL_RE = re.compile(r"\b(?P<api>memcpy|memmove|memset|strcpy|strncpy)\s*\((?P<args>.*)\)\s*;")


def _canonical_type(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip())


def _collect_structs(text: str) -> dict[str, StructInfo]:
    structs: dict[str, StructInfo] = {}

    def add_struct(primary_type: str, type_names: set[str], body: str) -> None:
        info = StructInfo(primary_type=primary_type, type_names=set(type_names))
        for field in ARRAY_FIELD_RE.finditer(";" + body):
            name = field.group("name")
            info.array_fields[name] = ArrayFieldInfo(
                struct_type=primary_type,
                name=name,
                count_expr=field.group("count").strip(),
            )
        for name in info.type_names:
            structs[_canonical_type(name)] = info

    for match in STRUCT_TYPEDEF_RE.finditer(text):
        alias = match.group("alias")
        tag = match.group("tag")
        names = {alias}
        if tag:
            names.add(f"{match.group('kind')} {tag}")
        add_struct(alias, names, match.group("body"))

    for match in PLAIN_STRUCT_RE.finditer(text):
        tag = match.group("tag")
        type_name = f"{match.group('kind')} {tag}"
        if _canonical_type(type_name) not in structs:
            add_struct(type_name, {type_name}, match.group("body"))

    return structs


def _split_args(args: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    in_string: str | None = None
    escape = False
    for char in args:
        if in_string is not None:
            current.append(char)
            if escape:
                escape = False
            elif char == "\\":
                escape = True
            elif char == in_string:
                in_string = None
            continue
        if char in {'"', "'"}:
            in_string = char
            current.append(char)
            continue
        if char in "([{":
            depth += 1
        elif char in ")]}" and depth > 0:
            depth -= 1
        if char == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    if current or args.strip():
        parts.append("".join(current).strip())
    return parts


def _allocation_size(api: str, args: str) -> str | None:
    parts = _split_args(args)
    if api == "malloc" and len(parts) >= 1:
        return parts[0]
    if api == "calloc" and len(parts) >= 2:
        return f"({parts[0]}) * ({parts[1]})"
    if api == "realloc" and len(parts) >= 2:
        return parts[1]
    return None


def _strip_casts(expr: str) -> str:
    expr = expr.strip()
    changed = True
    while changed:
        changed = False
        new_expr = re.sub(r"^\(\s*(?:const\s+)?(?:void|char|unsigned\s+char|[A-Za-z_]\w*(?:\s*\*)?)\s*\*\s*\)\s*", "", expr)
        if new_expr != expr:
            expr = new_expr.strip()
            changed = True
    return expr.strip()


def _dest_base(dest: str) -> str | None:
    dest = _strip_casts(dest).strip()
    dest = dest.strip("() ")
    match = re.match(r"&\s*(?P<var>[A-Za-z_]\w*)\s*\[\s*0\s*\]$", dest)
    if match:
        return match.group("var")
    match = re.match(r"(?P<var>[A-Za-z_]\w*)$", dest)
    if match:
        return match.group("var")
    return None


def _dest_field(dest: str) -> tuple[str, str] | None:
    dest = _strip_casts(dest).strip()
    dest = dest.lstrip("&").strip()
    match = re.match(r"(?P<ptr>[A-Za-z_]\w*)\s*->\s*(?P<field>[A-Za-z_]\w*)$", dest)
    if match:
        return match.group("ptr"), match.group("field")
    match = re.match(r"(?P<ptr>[A-Za-z_]\w*)\s*->\s*(?P<field>[A-Za-z_]\w*)\s*\[\s*0\s*\]$", dest)
    if match:
        return match.group("ptr"), match.group("field")
    return None


def _needs_write_check(line: str, match: re.Match[str]) -> bool:
    after = line[match.end():]
    return bool(re.match(r"\s*(?:[+\-*/%&|^]?=|\+\+|--)", after))


def _site(relative_path: str, line_number: int) -> str:
    escaped = f"{relative_path}:{line_number}".replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _register_line(var: str, size_expr: str) -> str:
    return f"boasan_register_object((void *)({var}), (uint64_t)({size_expr}), NULL, 0);"


def _check_object_line(var: str, addr_expr: str, size_expr: str, site: str) -> str:
    return (
        f"boasan_check_object((void *)({var}), (void *)({addr_expr}), "
        f"(uint64_t)({size_expr}), 1, {site});"
    )


def _check_field_line(type_name: str, ptr: str, field: str, addr_expr: str, access_size: str, site: str) -> str:
    return (
        f"boasan_check_field((void *)({ptr}), (uint64_t)sizeof(*({ptr})), "
        f"(uint32_t)offsetof({type_name}, {field}), "
        f"(uint32_t)sizeof((({type_name} *)0)->{field}), "
        f"(void *)({addr_expr}), (uint64_t)({access_size}), 1, {site});"
    )


def instrument_source_text(text: str, *, relative_path: str = "<source>") -> tuple[str, InstrumentedSource]:
    structs = _collect_structs(text)
    pointer_types: dict[str, str] = {}
    allocation_sizes: dict[str, str] = {}
    output_lines: list[str] = []
    edits: list[InstrumentationEdit] = []
    inserted_checks = 0
    inserted_registrations = 0

    for line_number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        indent = line[: len(line) - len(line.lstrip())]
        before: list[tuple[str, str, str]] = []
        after: list[tuple[str, str, str]] = []

        for decl in POINTER_DECL_RE.finditer(line):
            pointer_types[decl.group("var")] = _canonical_type(decl.group("type"))

        inline_alloc = INLINE_MALLOC_RE.search(line)
        if inline_alloc:
            pointer_types[inline_alloc.group("var")] = _canonical_type(inline_alloc.group("type"))

        malloc_match = inline_alloc or MALLOC_RE.search(line)
        if malloc_match:
            size_expr = _allocation_size(malloc_match.group("api"), malloc_match.group("args"))
            if size_expr:
                var = malloc_match.group("var")
                cast_type = ALLOC_CAST_TYPE_RE.search(line)
                if cast_type:
                    pointer_types.setdefault(var, _canonical_type(cast_type.group("type")))
                allocation_sizes[var] = size_expr
                after.append(("object_register", _register_line(var, size_expr), var))

        new_match = NEW_ARRAY_RE.search(line)
        if new_match:
            var = new_match.group("var")
            type_name = _canonical_type(new_match.group("type"))
            pointer_types.setdefault(var, type_name)
            size_expr = f"({new_match.group('count')}) * sizeof({type_name})"
            allocation_sizes[var] = size_expr
            after.append(("object_register", _register_line(var, size_expr), var))

        memory_call = MEMORY_CALL_RE.search(line)
        if memory_call:
            api = memory_call.group("api")
            args = _split_args(memory_call.group("args"))
            if args:
                dest = args[0]
                length_expr: str | None = None
                if api in {"memcpy", "memmove", "memset"} and len(args) >= 3:
                    length_expr = args[2]
                elif api == "strncpy" and len(args) >= 3:
                    length_expr = args[2]
                elif api == "strcpy" and len(args) >= 2:
                    length_expr = f"strlen({args[1]}) + 1"

                field_dest = _dest_field(dest)
                if field_dest and length_expr is not None:
                    ptr, field_name = field_dest
                    type_name = pointer_types.get(ptr)
                    struct = structs.get(_canonical_type(type_name or ""))
                    if type_name and struct and field_name in struct.array_fields:
                        before.append(
                            (
                                "field_bulk_check",
                                _check_field_line(
                                    struct.primary_type,
                                    ptr,
                                    field_name,
                                    dest,
                                    length_expr,
                                    _site(relative_path, line_number),
                                ),
                                f"{ptr}->{field_name}",
                            )
                        )
                elif length_expr is not None:
                    base = _dest_base(dest)
                    if base and base in pointer_types:
                        before.append(
                            (
                                "object_bulk_check",
                                _check_object_line(base, dest, length_expr, _site(relative_path, line_number)),
                                base,
                            )
                        )

        for match in FIELD_SUBSCRIPT_RE.finditer(line):
            if not _needs_write_check(line, match):
                continue
            ptr = match.group("ptr")
            field_name = match.group("field")
            type_name = pointer_types.get(ptr)
            struct = structs.get(_canonical_type(type_name or ""))
            if not type_name or not struct or field_name not in struct.array_fields:
                continue
            access_expr = match.group(0)
            before.append(
                (
                    "field_index_check",
                    _check_field_line(
                        struct.primary_type,
                        ptr,
                        field_name,
                        f"&({access_expr})",
                        f"sizeof(({ptr})->{field_name}[0])",
                        _site(relative_path, line_number),
                    ),
                    access_expr,
                )
            )

        if "->" not in line:
            for match in OBJECT_SUBSCRIPT_WRITE_RE.finditer(line):
                var = match.group("var")
                if var not in pointer_types:
                    continue
                access_expr = f"{var}[{match.group('index')}]"
                before.append(
                    (
                        "object_index_check",
                        _check_object_line(var, f"&({access_expr})", f"sizeof({access_expr})", _site(relative_path, line_number)),
                        access_expr,
                    )
                )

        for kind, edit, expression in before:
            output_lines.append(f"{indent}{edit}")
            inserted_checks += 1
            edits.append(InstrumentationEdit(relative_path, line_number, kind, expression, f"{relative_path}:{line_number}"))
        output_lines.append(line)
        for kind, edit, expression in after:
            output_lines.append(f"{indent}{edit}")
            inserted_registrations += 1
            edits.append(InstrumentationEdit(relative_path, line_number, kind, expression, f"{relative_path}:{line_number}"))

    transformed = "\n".join(output_lines)
    if text.endswith("\n"):
        transformed += "\n"

    if inserted_checks or inserted_registrations:
        includes: list[str] = []
        if "boasan_rt.h" not in transformed:
            includes.append('#include "boasan_rt.h"')
        if "offsetof(" in transformed and "<stddef.h>" not in transformed:
            includes.append("#include <stddef.h>")
        if "strlen(" in transformed and "<string.h>" not in transformed:
            includes.append("#include <string.h>")
        if includes:
            transformed = "\n".join(includes) + "\n" + transformed

    return transformed, InstrumentedSource(
        relative_path=relative_path,
        output_path="",
        inserted_checks=inserted_checks,
        inserted_registrations=inserted_registrations,
        edits=edits,
    )


def _write_instrumented_sources(
    case: dict[str, Any],
    juliet_root: Path,
    source_root: Path,
) -> tuple[list[Path], list[InstrumentedSource]]:
    transformed_sources: list[Path] = []
    metadata: list[InstrumentedSource] = []

    for rel in case.get("source_files", []):
        source = juliet_root / str(rel)
        if not source.exists():
            continue
        destination = source_root / str(rel)
        destination.parent.mkdir(parents=True, exist_ok=True)
        if source.suffix.lower() in SOURCE_EXTENSIONS | {".h", ".hpp", ".hxx"}:
            transformed, info = instrument_source_text(_read_text(source), relative_path=str(rel))
            destination.write_text(transformed, encoding="utf-8")
            info.output_path = str(destination)
            metadata.append(info)
        else:
            shutil.copy2(source, destination)
        if source.suffix.lower() in SOURCE_EXTENSIONS:
            transformed_sources.append(destination)

    return transformed_sources, metadata


def _compile_instrumented_case(
    case: dict[str, Any],
    juliet_root: Path,
    build_root: Path,
    *,
    cc: str,
    cxx: str,
    timeout: int,
) -> tuple[bool, Path | None, list[InstrumentedSource], list[str], str]:
    case_id = _safe_name(str(case["id"]))
    case_build = build_root / case_id
    source_root = case_build / "src"
    case_build.mkdir(parents=True, exist_ok=True)
    source_root.mkdir(parents=True, exist_ok=True)

    transformed_sources, source_metadata = _write_instrumented_sources(case, juliet_root, source_root)
    include_dir = juliet_root / "testcasesupport"
    support_files = [
        juliet_root / "testcasesupport" / "io.c",
        juliet_root / "testcasesupport" / "std_thread.c",
    ]
    all_sources = transformed_sources + [path for path in support_files if path.exists()] + [RUNTIME_DIR / "boasan_rt.c"]
    objects: list[Path] = []
    logs: list[str] = []
    compile_commands: list[str] = []

    common_flags = [
        "-O0",
        "-g",
        "-w",
        "-fno-pie",
        "-fno-omit-frame-pointer",
        "-fno-strict-aliasing",
        "-DINCLUDEMAIN",
        "-DOMITGOOD",
        "-I",
        str(include_dir),
        "-I",
        str(RUNTIME_DIR),
    ]

    for index, source in enumerate(all_sources):
        if not source.exists() or source.suffix.lower() not in SOURCE_EXTENSIONS:
            continue
        obj = case_build / f"{index}_{_safe_name(source.name)}.o"
        compiler = cc if source == RUNTIME_DIR / "boasan_rt.c" else _compiler_for(source, cc, cxx)
        cmd = [compiler, *common_flags, "-c", str(source), "-o", str(obj)]
        compile_commands.append(" ".join(cmd))
        completed = _run(cmd, timeout=timeout)
        logs.append(f"$ {' '.join(cmd)}\n{completed.stdout}")
        if completed.returncode != 0:
            return False, None, source_metadata, compile_commands, "\n".join(logs)
        objects.append(obj)

    if not objects:
        return False, None, source_metadata, compile_commands, "no compilable source files found"

    binary = case_build / case_id
    source_paths = [juliet_root / rel for rel in case.get("source_files", [])]
    linker = cxx if _has_cxx_source(source_paths) else cc
    link_cmd = [linker, "-no-pie", "-pthread", *[str(obj) for obj in objects], "-ldl", "-o", str(binary)]
    compile_commands.append(" ".join(link_cmd))
    completed = _run(link_cmd, timeout=timeout)
    logs.append(f"$ {' '.join(link_cmd)}\n{completed.stdout}")
    if completed.returncode != 0:
        return False, None, source_metadata, compile_commands, "\n".join(logs)
    return True, binary, source_metadata, compile_commands, "\n".join(logs)


def _run_binary(binary: Path, *, timeout: int) -> tuple[int | None, list[str], str, bool]:
    cmd = [str(binary)]
    env = os.environ.copy()
    env.setdefault("BOASAN_OPTIONS", "halt_on_error=1")
    try:
        completed = _run(cmd, timeout=timeout, env=env)
    except subprocess.TimeoutExpired as exc:
        output = (exc.stdout or "") + (exc.stderr or "")
        return None, cmd, output, "BOASan: intra-object overflow" in output
    reported = "BOASan: intra-object overflow" in completed.stdout
    return completed.returncode, cmd, completed.stdout, reported


def _result(
    case: dict[str, Any],
    *,
    status: str,
    binary: Path | None = None,
    sources: list[InstrumentedSource] | None = None,
    compile_command: list[str] | None = None,
    compile_log: str = "",
    run_command: list[str] | None = None,
    run_returncode: int | None = None,
    run_log: str = "",
    boasan_reported: bool = False,
) -> SourceRuntimeCaseResult:
    sources = sources or []
    return SourceRuntimeCaseResult(
        id=str(case.get("id")),
        primary_file=str(case.get("primary_file")),
        source_files=[str(item) for item in case.get("source_files", [])],
        language=str(case.get("language", "unknown")),
        flow_variant=case.get("flow_variant"),
        sink_apis=[str(item) for item in case.get("sink_apis", [])],
        status=status,
        binary=str(binary) if binary is not None else None,
        transformed_sources=[source.output_path for source in sources],
        inserted_checks=sum(source.inserted_checks for source in sources),
        inserted_registrations=sum(source.inserted_registrations for source in sources),
        compile_command=compile_command or [],
        compile_log=compile_log[-12000:],
        run_command=run_command or [],
        run_returncode=run_returncode,
        run_log=run_log[-12000:],
        boasan_reported=boasan_reported,
    )


def _summarize(results: list[SourceRuntimeCaseResult], selected_count: int) -> dict[str, Any]:
    by_status: dict[str, int] = {}
    by_api: dict[str, int] = {}
    for result in results:
        by_status[result.status] = by_status.get(result.status, 0) + 1
        for api in result.sink_apis:
            by_api[api] = by_api.get(api, 0) + 1
    return {
        "selected_count": selected_count,
        "processed_count": len(results),
        "compiled_count": sum(1 for result in results if result.status not in {"compile_failed"}),
        "boasan_reported_count": sum(1 for result in results if result.boasan_reported),
        "runtime_clean_count": by_status.get("runtime_clean", 0),
        "runtime_failed_without_report_count": by_status.get("runtime_failed_without_report", 0),
        "compile_failed_count": by_status.get("compile_failed", 0),
        "uninstrumented_count": by_status.get("uninstrumented", 0),
        "total_inserted_checks": sum(result.inserted_checks for result in results),
        "total_inserted_registrations": sum(result.inserted_registrations for result in results),
        "by_status": dict(sorted(by_status.items())),
        "by_sink_api": dict(sorted(by_api.items())),
        "notes": [
            "This is a source-assisted oracle backend for Juliet ground truth.",
            "Array fields use boasan_check_field; Juliet struct-array heap cases use registered-object checks.",
            "The backend validates the BOASan runtime/reporting path and is not the final binary rewriting backend.",
        ],
    }


def render_source_summary_md(summary: dict[str, Any], results: list[SourceRuntimeCaseResult]) -> str:
    lines = [
        "# BOASan Juliet Source-Assisted Runtime Batch",
        "",
        "## Summary",
        "",
        f"- Selected cases: `{summary.get('selected_count', 0)}`",
        f"- Processed cases: `{summary.get('processed_count', 0)}`",
        f"- Compiled cases: `{summary.get('compiled_count', 0)}`",
        f"- BOASan reports: `{summary.get('boasan_reported_count', 0)}`",
        f"- Runtime clean: `{summary.get('runtime_clean_count', 0)}`",
        f"- Runtime failures without report: `{summary.get('runtime_failed_without_report_count', 0)}`",
        f"- Compile failures: `{summary.get('compile_failed_count', 0)}`",
        f"- Uninstrumented cases: `{summary.get('uninstrumented_count', 0)}`",
        f"- Inserted checks: `{summary.get('total_inserted_checks', 0)}`",
        f"- Object registrations: `{summary.get('total_inserted_registrations', 0)}`",
        "",
        "## Status",
        "",
    ]
    for status, count in summary.get("by_status", {}).items():
        lines.append(f"- `{status}`: `{count}`")
    lines.extend(["", "## Reported Cases", ""])
    reported = [result for result in results if result.boasan_reported]
    if not reported:
        lines.append("No BOASan runtime reports were observed.")
    for result in reported[:50]:
        lines.append(
            f"- `{result.id}` checks=`{result.inserted_checks}` "
            f"registrations=`{result.inserted_registrations}` return=`{result.run_returncode}`"
        )
    lines.extend(["", "## Notes", ""])
    for note in summary.get("notes", []):
        lines.append(f"- {note}")
    lines.append("")
    return "\n".join(lines)


def run_source_assisted_batch(
    manifest: str | Path,
    juliet_root: str | Path,
    out_dir: str | Path,
    *,
    limit: int | None = None,
    keep_build: bool = False,
    cc: str = "cc",
    cxx: str = "c++",
    compile_timeout: int = 120,
    run_timeout: int = 30,
) -> tuple[list[SourceRuntimeCaseResult], dict[str, Any]]:
    manifest_path = Path(manifest)
    root = Path(juliet_root).resolve()
    output = Path(out_dir)
    build_root = output / "build"
    output.mkdir(parents=True, exist_ok=True)
    build_root.mkdir(parents=True, exist_ok=True)

    cases = _select_cwe122_cwe805_heap_struct(_load_manifest(manifest_path))
    selected_count = len(cases)
    if limit is not None:
        cases = cases[:limit]

    results: list[SourceRuntimeCaseResult] = []
    for index, case in enumerate(cases, start=1):
        print(f"[{index}/{len(cases)}] {case['id']}", flush=True)
        ok, binary, sources, compile_commands, compile_log = _compile_instrumented_case(
            case,
            root,
            build_root,
            cc=cc,
            cxx=cxx,
            timeout=compile_timeout,
        )
        if not ok or binary is None:
            results.append(
                _result(
                    case,
                    status="compile_failed",
                    sources=sources,
                    compile_command=compile_commands,
                    compile_log=compile_log,
                )
            )
            continue
        if sum(source.inserted_checks for source in sources) == 0:
            results.append(
                _result(
                    case,
                    status="uninstrumented",
                    binary=binary,
                    sources=sources,
                    compile_command=compile_commands,
                    compile_log=compile_log,
                )
            )
            if not keep_build:
                shutil.rmtree(binary.parent, ignore_errors=True)
            continue

        returncode, run_command, run_log, reported = _run_binary(binary, timeout=run_timeout)
        status = "boasan_reported" if reported else ("runtime_clean" if returncode == 0 else "runtime_failed_without_report")
        results.append(
            _result(
                case,
                status=status,
                binary=binary if keep_build else None,
                sources=sources,
                compile_command=compile_commands,
                compile_log=compile_log,
                run_command=run_command,
                run_returncode=returncode,
                run_log=run_log,
                boasan_reported=reported,
            )
        )
        if not keep_build:
            shutil.rmtree(binary.parent, ignore_errors=True)

    summary = _summarize(results, selected_count)
    write_json(output / "source_runtime_summary.json", summary)
    write_json(output / "source_runtime_results.json", [_dataclass_to_dict(result) for result in results])
    with (output / "source_runtime_results.jsonl").open("w", encoding="utf-8") as handle:
        for result in results:
            handle.write(json.dumps(_dataclass_to_dict(result), sort_keys=True) + "\n")
    (output / "summary.md").write_text(render_source_summary_md(summary, results), encoding="utf-8")
    return results, summary
