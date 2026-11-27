from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .metadata import write_json


SOURCE_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx"}
RELATED_EXTENSIONS = SOURCE_EXTENSIONS | {".h", ".hpp", ".hxx"}
DEFAULT_TARGET_CWES = ("CWE121", "CWE122", "CWE124", "CWE126", "CWE127")

MEMORY_API_RE = re.compile(r"\b(memcpy|memmove|memset|strcpy|strncpy|sprintf|snprintf)\s*\(")
ARRAY_FIELD_DECL_RE = re.compile(
    r"(?:typedef\s+)?(?:struct|class)\b[\s\S]{0,3000}?\{[\s\S]{0,3000}?"
    r"\b(?:char|wchar_t|int|short|long|float|double|unsigned\s+char|uint\d+_t|int\d+_t)"
    r"\s+\w+\s*\[[^\]]+\]",
    re.MULTILINE,
)
FIELD_ARRAY_ACCESS_RE = re.compile(r"(?:->|\.)\s*\w+\s*\[")
BAD_FUNCTION_RE = re.compile(r"\b(?:bad|CWE\d+_[A-Za-z0-9_]+_bad)\s*\(")
STRUCT_ALLOCATION_RE = re.compile(
    r"\bmalloc\s*\(\s*(\d+)\s*\*\s*sizeof\s*\(\s*([A-Za-z_]\w*)\s*\)\s*\)"
)
STRUCT_NEW_ARRAY_RE = re.compile(r"\bnew\s+([A-Za-z_]\w*)\s*\[\s*(\d+)\s*\]")
STRUCT_COPY_RE = re.compile(
    r"\bmem(?:cpy|move)\s*\(\s*data\s*,\s*source\s*,\s*(\d+)\s*\*\s*sizeof\s*\(\s*([A-Za-z_]\w*)\s*\)\s*\)"
)
STRUCT_LOOP_RE = re.compile(r"\bfor\s*\([^;]*;\s*i\s*<\s*(\d+)\s*;[^)]*\)")


@dataclass
class JulietIntraObjectCase:
    id: str
    cwe: str
    weakness: str
    functional_variant: str
    flow_variant: str | None
    object_kind: str
    language: str
    primary_file: str
    source_files: list[str]
    confidence: float
    tags: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    sink_apis: list[str] = field(default_factory=list)
    expected_bug_class: str = "intra-object field overflow candidate"


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _source_files(root: Path, target_cwes: Iterable[str]) -> list[Path]:
    targets = tuple(target_cwes)
    files: list[Path] = []
    for path in root.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in SOURCE_EXTENSIONS:
            continue
        rel = path.relative_to(root).as_posix()
        if any(target in rel for target in targets):
            files.append(path)
    return sorted(files)


def _case_key(path: Path) -> str:
    stem = path.stem
    match = re.match(r"(.+_\d{2})(?:[a-z]|_(?:bad|good[A-Za-z0-9_]*))$", stem)
    return match.group(1) if match else stem


def _case_id(root: Path, key: str, representative: Path) -> str:
    rel_parent = representative.parent.relative_to(root).as_posix()
    raw = f"{rel_parent}/{key}"
    return re.sub(r"[^A-Za-z0-9_.-]+", "__", raw).strip("_")


def _cwe_info(path: Path) -> tuple[str, str]:
    for part in path.parts:
        if part.startswith("CWE") and re.match(r"CWE\d+", part):
            cwe = re.match(r"(CWE\d+)", part)
            return (cwe.group(1) if cwe else "unknown", part)
    match = re.search(r"(CWE\d+)", path.name)
    if match:
        return match.group(1), match.group(1)
    return "unknown", "unknown"


def _flow_variant(key: str) -> str | None:
    match = re.search(r"_(\d{2})$", key)
    return match.group(1) if match else None


def _functional_variant(key: str) -> str:
    if "__" not in key:
        return key
    variant = key.split("__", 1)[1]
    return re.sub(r"_\d{2}$", "", variant)


def _language(files: list[Path]) -> str:
    if any(path.suffix.lower() in {".cc", ".cpp", ".cxx"} for path in files):
        return "c++"
    return "c"


def _object_kind(cwe: str, text: str, key: str) -> str:
    lower_key = key.lower()
    if cwe == "CWE122" or "malloc(" in text or "new " in text:
        return "heap"
    if "global" in lower_key:
        return "global"
    if cwe == "CWE121":
        return "stack"
    if cwe in {"CWE124", "CWE126", "CWE127"}:
        return "buffer"
    return "unknown"


def _obvious_allocation_boundary_overflow(text: str) -> bool:
    allocations = [(int(count), type_name) for count, type_name in STRUCT_ALLOCATION_RE.findall(text)]
    allocations.extend((int(count), type_name) for type_name, count in STRUCT_NEW_ARRAY_RE.findall(text))
    copies = [(int(count), type_name) for count, type_name in STRUCT_COPY_RE.findall(text)]
    loop_bound = max((int(count) for count in STRUCT_LOOP_RE.findall(text)), default=0)
    indexed_copy = bool(re.search(r"\bdata\s*\[\s*i\s*\]\s*=\s*source\s*\[\s*i\s*\]", text))
    return any(
        any(copied > allocated and copied_type == type_name for copied, copied_type in copies)
        or (indexed_copy and loop_bound > allocated)
        for allocated, type_name in allocations
    )


def _score_case(key: str, files: list[Path]) -> tuple[float, list[str], list[str], list[str]]:
    text = "\n".join(_read_text(path) for path in files)
    lower_key = key.lower()
    score = 0.0
    tags: list[str] = []
    reasons: list[str] = []

    def add(points: float, tag: str, reason: str) -> None:
        nonlocal score
        score += points
        tags.append(tag)
        reasons.append(reason)

    if "cwe805" in lower_key:
        add(0.20, "cwe805", "Juliet functional variant uses CWE805 incorrect buffer length")
    if "struct" in lower_key or "class" in lower_key:
        add(0.35, "struct_variant", "file name marks a struct/class buffer variant")
    if "cwe805" in lower_key and ("struct" in lower_key or "class" in lower_key) and ARRAY_FIELD_DECL_RE.search(text):
        add(0.25, "high_confidence_seed", "CWE805 struct/class variant also declares an array field")
    if ARRAY_FIELD_DECL_RE.search(text):
        add(0.25, "array_field_decl", "source declares an array field inside a struct/class")
    if FIELD_ARRAY_ACCESS_RE.search(text):
        add(0.20, "field_array_access", "source accesses a field as an array")
    if BAD_FUNCTION_RE.search(text):
        add(0.05, "bad_function", "source contains a Juliet bad function")

    sink_apis = sorted(set(MEMORY_API_RE.findall(text)))
    if sink_apis:
        add(0.15, "bulk_api", "source uses a bulk/string memory API")
    if re.search(r"\bfor\s*\(", text) and FIELD_ARRAY_ACCESS_RE.search(text):
        add(0.10, "loop_field_access", "source loops over a field array")
    if re.search(r"\b(?:malloc|calloc|realloc)\s*\(", text):
        tags.append("heap_allocation")
    if re.search(r"\b(?:memcpy|memmove|memset)\s*\(", text):
        tags.append("binary_bulk_copy")

    score = max(0.0, min(0.99, score))
    return score, sorted(set(tags)), list(dict.fromkeys(reasons)), sink_apis


def _related_case_files(root: Path, primary: Path, key: str) -> list[Path]:
    related: list[Path] = []
    for path in primary.parent.iterdir():
        if not path.is_file() or path.suffix.lower() not in RELATED_EXTENSIONS:
            continue
        if _case_key(path) == key:
            related.append(path)
    return sorted(related)


def curate_juliet_intra_object_cases(
    juliet_root: str | Path,
    *,
    target_cwes: Iterable[str] = DEFAULT_TARGET_CWES,
    min_confidence: float = 0.70,
    max_cases: int | None = None,
) -> list[JulietIntraObjectCase]:
    root = Path(juliet_root).resolve()
    if not root.exists():
        raise FileNotFoundError(root)

    grouped: dict[str, tuple[Path, list[Path]]] = {}
    for primary in _source_files(root, target_cwes):
        key = _case_key(primary)
        group_id = f"{primary.parent.relative_to(root).as_posix()}/{key}"
        if group_id in grouped:
            continue
        grouped[group_id] = (primary, _related_case_files(root, primary, key))

    cases: list[JulietIntraObjectCase] = []
    for key_with_parent, (primary, files) in grouped.items():
        key = key_with_parent.rsplit("/", 1)[-1]
        source = "\n".join(_read_text(path) for path in files)
        if _obvious_allocation_boundary_overflow(source):
            continue
        score, tags, reasons, sink_apis = _score_case(key, files)
        if score < min_confidence:
            continue
        cwe, weakness = _cwe_info(primary.relative_to(root))
        case = JulietIntraObjectCase(
            id=_case_id(root, key, primary),
            cwe=cwe,
            weakness=weakness,
            functional_variant=_functional_variant(key),
            flow_variant=_flow_variant(key),
            object_kind=_object_kind(cwe, source, key),
            language=_language(files),
            primary_file=primary.relative_to(root).as_posix(),
            source_files=[path.relative_to(root).as_posix() for path in files],
            confidence=score,
            tags=tags,
            reasons=reasons,
            sink_apis=sink_apis,
        )
        cases.append(case)

    cases.sort(key=lambda item: (-item.confidence, item.cwe, item.primary_file))
    if max_cases is not None:
        cases = cases[:max_cases]
    return cases


def _case_to_dict(case: JulietIntraObjectCase) -> dict[str, object]:
    return {
        "id": case.id,
        "cwe": case.cwe,
        "weakness": case.weakness,
        "functional_variant": case.functional_variant,
        "flow_variant": case.flow_variant,
        "object_kind": case.object_kind,
        "language": case.language,
        "primary_file": case.primary_file,
        "source_files": case.source_files,
        "confidence": case.confidence,
        "tags": case.tags,
        "reasons": case.reasons,
        "sink_apis": case.sink_apis,
        "expected_bug_class": case.expected_bug_class,
    }


def _summary(cases: list[JulietIntraObjectCase], root: Path) -> dict[str, object]:
    by_cwe: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    by_api: dict[str, int] = {}
    for case in cases:
        by_cwe[case.cwe] = by_cwe.get(case.cwe, 0) + 1
        by_kind[case.object_kind] = by_kind.get(case.object_kind, 0) + 1
        for api in case.sink_apis:
            by_api[api] = by_api.get(api, 0) + 1
    return {
        "juliet_root": str(root),
        "case_count": len(cases),
        "by_cwe": dict(sorted(by_cwe.items())),
        "by_object_kind": dict(sorted(by_kind.items())),
        "by_sink_api": dict(sorted(by_api.items())),
        "selection_notes": [
            "A struct/class variant name alone is not evidence of an intra-object overflow.",
            "Obvious array-of-struct allocation-boundary overflows are excluded.",
            "Medium-confidence candidates require source evidence for struct/class array fields.",
            "The manifest contains candidates, not verified field-boundary ground truth; BOASan still analyzes compiled x86-64 ELF binaries.",
        ],
    }


def render_juliet_summary_md(summary: dict[str, object], cases: list[JulietIntraObjectCase]) -> str:
    lines = [
        "# BOASan Juliet/SARD Intra-Object Dataset",
        "",
        f"- Juliet root: `{summary.get('juliet_root')}`",
        f"- Selected cases: `{summary.get('case_count', 0)}`",
        "",
        "## Distribution",
        "",
        "### By CWE",
        "",
    ]
    for cwe, count in dict(summary.get("by_cwe", {})).items():
        lines.append(f"- `{cwe}`: `{count}`")
    lines.extend(["", "### By Object Kind", ""])
    for kind, count in dict(summary.get("by_object_kind", {})).items():
        lines.append(f"- `{kind}`: `{count}`")
    lines.extend(["", "### By Sink API", ""])
    by_api = dict(summary.get("by_sink_api", {}))
    if not by_api:
        lines.append("No bulk/string sink APIs detected.")
    for api, count in by_api.items():
        lines.append(f"- `{api}`: `{count}`")
    lines.extend(["", "## Top Cases", ""])
    for case in cases[:25]:
        lines.append(
            f"- `{case.id}` cwe=`{case.cwe}` kind=`{case.object_kind}` "
            f"confidence=`{case.confidence:.2f}` primary=`{case.primary_file}`"
        )
    lines.append("")
    return "\n".join(lines)


def write_juliet_intra_object_dataset(
    juliet_root: str | Path,
    out_dir: str | Path,
    *,
    target_cwes: Iterable[str] = DEFAULT_TARGET_CWES,
    min_confidence: float = 0.70,
    max_cases: int | None = None,
    copy_sources: bool = False,
) -> tuple[list[JulietIntraObjectCase], dict[str, object]]:
    root = Path(juliet_root).resolve()
    output = Path(out_dir)
    output.mkdir(parents=True, exist_ok=True)

    cases = curate_juliet_intra_object_cases(
        root,
        target_cwes=target_cwes,
        min_confidence=min_confidence,
        max_cases=max_cases,
    )
    summary = _summary(cases, root)

    write_json(output / "manifest.json", {"summary": summary, "cases": [_case_to_dict(case) for case in cases]})
    with (output / "cases.jsonl").open("w", encoding="utf-8") as handle:
        for case in cases:
            handle.write(json.dumps(_case_to_dict(case), sort_keys=True) + "\n")
    (output / "summary.md").write_text(render_juliet_summary_md(summary, cases), encoding="utf-8")

    if copy_sources:
        cases_root = output / "cases"
        for case in cases:
            case_root = cases_root / case.id
            case_root.mkdir(parents=True, exist_ok=True)
            for rel in case.source_files:
                src = root / rel
                dst = case_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)

    return cases, summary
