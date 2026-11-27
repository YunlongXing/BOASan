from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..metadata import read_json, write_json


FIELD_KIND_IDS = {
    "unknown": 0,
    "scalar": 1,
    "pointer": 2,
    "array": 3,
}

BULK_STRING_TOKENS = ("memcpy", "memmove", "memset", "strcpy", "strncpy", "memcpy_chk", "bulk access")
COMMON_PREFIX_ARRAY_SIZES = (32, 64, 128, 256, 512, 1024, 2048)
COMMON_PREFIX_MIN_REMAINDER = 8


@dataclass(frozen=True)
class PreloadMetadataEntry:
    object_id: str
    object_size: int
    field_id: str
    field_offset: int
    field_size: int
    kind: int
    confidence: int
    source: str
    reason: str
    allocation_site: int | None = None


@dataclass
class PreloadMetadataResult:
    metadata_path: str
    summary_path: str
    entry_count: int
    entries: list[PreloadMetadataEntry] = field(default_factory=list)
    skipped: list[dict[str, Any]] = field(default_factory=list)


def _field_id(field: dict[str, Any]) -> str:
    return f"{field.get('object_id')}:field_{int(field.get('offset', 0)):x}"


def _confidence_byte(value: Any) -> int:
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return 0
    if numeric <= 1.0:
        numeric *= 100.0
    return max(0, min(100, int(round(numeric))))


def _allocation_site(obj: dict[str, Any]) -> int | None:
    value = obj.get("allocation_site")
    if value is None:
        return None
    try:
        site = int(value)
    except (TypeError, ValueError):
        return None
    return site if site >= 0 else None


def _bulk_write_field_ids(accesses: list[dict[str, Any]]) -> set[str]:
    ids: set[str] = set()
    for access in accesses:
        field_id = access.get("field_id")
        if not field_id:
            continue
        if not bool(access.get("is_write")):
            continue
        reason = str(access.get("reason", "")).lower()
        instruction = str(access.get("instruction", "")).lower()
        if any(token in reason or token in instruction for token in BULK_STRING_TOKENS):
            ids.add(str(field_id))
    return ids


def _field_has_bulk_evidence(field: dict[str, Any]) -> bool:
    evidence = " ".join(str(item).lower() for item in field.get("evidence", []))
    return any(token in evidence for token in BULK_STRING_TOKENS)


def _field_has_indexed_evidence(field: dict[str, Any] | None) -> bool:
    if field is None:
        return False
    evidence = " ".join(str(item).lower() for item in field.get("evidence", []))
    return "indexed access" in evidence


def build_preload_metadata_entries(
    objects: list[dict[str, Any]],
    fields: list[dict[str, Any]],
    accesses: list[dict[str, Any]] | None = None,
    *,
    min_object_confidence: float = 0.8,
    min_field_confidence: float = 0.8,
    min_field_size: int = 4,
    require_bulk_string_evidence: bool = True,
    include_layout_gaps: bool = False,
    min_layout_gap_size: int = 32,
    split_common_prefix_arrays: bool = True,
    require_unique_object_size_for_layout_gaps: bool = True,
    coalesce_indexed_subfields: bool = True,
    allow_field_evidence_entries: bool = True,
) -> tuple[list[PreloadMetadataEntry], list[dict[str, Any]]]:
    """Build LD_PRELOAD runtime sidecar entries from binary analysis output."""
    object_by_id = {str(obj.get("id")): obj for obj in objects}
    bulk_field_ids = _bulk_write_field_ids(accesses or [])
    entries: dict[tuple[int | None, int, int, int, int], PreloadMetadataEntry] = {}
    skipped: list[dict[str, Any]] = []

    for field in fields:
        object_id = str(field.get("object_id"))
        obj = object_by_id.get(object_id)
        if obj is None:
            skipped.append({"object_id": object_id, "field": _field_id(field), "reason": "missing object metadata"})
            continue
        field_id = _field_id(field)
        try:
            object_size = int(obj["size"])
            field_offset = int(field["offset"])
            field_size = int(field["size"])
            object_confidence = float(obj.get("confidence", 0.0))
            field_confidence = float(field.get("confidence", 0.0))
        except (KeyError, TypeError, ValueError):
            skipped.append({"object_id": object_id, "field": field_id, "reason": "missing numeric size/confidence"})
            continue

        if obj.get("kind") != "heap":
            skipped.append({"object_id": object_id, "field": field_id, "reason": "non-heap object"})
            continue
        if object_size <= 0 or field_size <= 0:
            skipped.append({"object_id": object_id, "field": field_id, "reason": "non-positive object or field size"})
            continue
        if field_size < min_field_size:
            skipped.append({"object_id": object_id, "field": field_id, "reason": "field below runtime metadata minimum size"})
            continue
        if field_offset < 0 or field_offset + field_size > object_size:
            skipped.append({"object_id": object_id, "field": field_id, "reason": "field outside object bounds"})
            continue
        if field_offset + field_size == object_size:
            skipped.append({"object_id": object_id, "field": field_id, "reason": "allocation-tail region has no enclosing intra-object boundary"})
            continue
        if object_confidence < min_object_confidence:
            skipped.append({"object_id": object_id, "field": field_id, "reason": "low object confidence"})
            continue
        if field.get("kind") != "array":
            skipped.append({"object_id": object_id, "field": field_id, "reason": "not an array field"})
            continue
        if field_confidence < min_field_confidence or not bool(field.get("allow_intra_object_check", False)):
            skipped.append({"object_id": object_id, "field": field_id, "reason": "field is not high-confidence checkable"})
            continue

        has_bulk_access = field_id in bulk_field_ids
        has_bulk_evidence = _field_has_bulk_evidence(field)
        if not allow_field_evidence_entries and not has_bulk_access:
            skipped.append({"object_id": object_id, "field": field_id, "reason": "no confirmed bulk access"})
            continue
        has_allowed_field_evidence = allow_field_evidence_entries and has_bulk_evidence
        if require_bulk_string_evidence and not (has_bulk_access or has_allowed_field_evidence):
            skipped.append({"object_id": object_id, "field": field_id, "reason": "no bulk/string field evidence"})
            continue

        kind = FIELD_KIND_IDS.get(str(field.get("kind", "unknown")), 0)
        allocation_site = _allocation_site(obj)
        key = (allocation_site, object_size, field_offset, field_size, kind)
        source = "bulk_access" if has_bulk_access else "field_evidence"
        entries[key] = PreloadMetadataEntry(
            object_id=object_id,
            object_size=object_size,
            field_id=field_id,
            field_offset=field_offset,
            field_size=field_size,
            kind=kind,
            confidence=_confidence_byte(field_confidence),
            source=source,
            reason="binary-recovered heap array field with bulk/string evidence",
            allocation_site=allocation_site,
        )

    if include_layout_gaps:
        gap_entries, gap_skipped = _layout_gap_entries(
            objects,
            fields,
            min_object_confidence=min_object_confidence,
            min_field_confidence=min_field_confidence,
            min_layout_gap_size=min_layout_gap_size,
            split_common_prefix_arrays=split_common_prefix_arrays,
            require_unique_object_size=require_unique_object_size_for_layout_gaps,
        )
        skipped.extend(gap_skipped)
        for entry in gap_entries:
            key = (entry.allocation_site, entry.object_size, entry.field_offset, entry.field_size, entry.kind)
            entries.setdefault(key, entry)

    entry_values = list(entries.values())
    if coalesce_indexed_subfields:
        entry_values, coalesce_skipped = _coalesce_indexed_prefix_subfields(
            entry_values,
            fields,
            object_by_id,
            min_object_confidence=min_object_confidence,
            min_field_confidence=min_field_confidence,
        )
        skipped.extend(coalesce_skipped)

    return (
        sorted(entry_values, key=lambda entry: (entry.object_size, entry.field_offset, entry.field_size, entry.field_id)),
        skipped,
    )


def _coalesce_indexed_prefix_subfields(
    entries: list[PreloadMetadataEntry],
    fields: list[dict[str, Any]],
    object_by_id: dict[str, dict[str, Any]],
    *,
    min_object_confidence: float,
    min_field_confidence: float,
) -> tuple[list[PreloadMetadataEntry], list[dict[str, Any]]]:
    fields_by_key: dict[tuple[str, int, int], dict[str, Any]] = {}
    fields_by_object: dict[str, list[dict[str, Any]]] = {}
    for field in fields:
        try:
            object_id = str(field.get("object_id"))
            offset = int(field["offset"])
            size = int(field["size"])
        except (KeyError, TypeError, ValueError):
            continue
        fields_by_key[(object_id, offset, size)] = field
        fields_by_object.setdefault(object_id, []).append(field)

    entries_by_object: dict[str, list[PreloadMetadataEntry]] = {}
    for entry in entries:
        entries_by_object.setdefault(entry.object_id, []).append(entry)

    replacements: list[PreloadMetadataEntry] = []
    remove_keys: set[tuple[str, int | None, int, int, int]] = set()
    skipped: list[dict[str, Any]] = []
    array_kind = FIELD_KIND_IDS["array"]
    for object_id, object_entries in entries_by_object.items():
        obj = object_by_id.get(object_id)
        if obj is None or obj.get("kind") != "heap":
            continue
        try:
            object_size = int(obj["size"])
            object_confidence = float(obj.get("confidence", 0.0))
        except (KeyError, TypeError, ValueError):
            continue
        allocation_site = _allocation_site(obj)
        if object_size <= 0 or object_confidence < min_object_confidence:
            continue

        candidates = sorted(
            [
                entry for entry in object_entries
                if entry.kind == array_kind
                and entry.source == "field_evidence"
                and entry.field_offset >= 0
                and entry.field_size > 0
            ],
            key=lambda entry: (entry.field_offset, entry.field_size),
        )
        if len(candidates) < 2 or candidates[0].field_offset != 0:
            continue

        prefix: list[PreloadMetadataEntry] = []
        expected_offset = 0
        for entry in candidates:
            if entry.field_offset != expected_offset:
                break
            field = fields_by_key.get((entry.object_id, entry.field_offset, entry.field_size))
            if not _field_has_indexed_evidence(field):
                break
            prefix.append(entry)
            expected_offset = entry.field_offset + entry.field_size

        if len(prefix) < 2:
            continue
        first_size = prefix[0].field_size
        prefix_size = expected_offset
        if first_size > 16 or prefix_size < 64 or prefix[1].field_size < first_size * 4:
            skipped.append({
                "object_id": object_id,
                "field": f"{object_id}:coalesce_indexed_prefix",
                "reason": "indexed prefix subfields did not match conservative coalescing shape",
            })
            continue
        if prefix_size > object_size:
            continue

        following_offsets: list[int] = []
        for field in fields_by_object.get(object_id, []):
            try:
                offset = int(field["offset"])
                confidence = float(field.get("confidence", 0.0))
            except (KeyError, TypeError, ValueError):
                continue
            if offset >= prefix_size and confidence >= 0.5:
                following_offsets.append(offset)
        if not following_offsets or min(following_offsets) != prefix_size:
            skipped.append({
                "object_id": object_id,
                "field": f"{object_id}:coalesce_indexed_prefix",
                "reason": "coalesced indexed prefix does not end at a recovered boundary",
            })
            continue

        confidence = min(entry.confidence for entry in prefix)
        for entry in prefix:
            remove_keys.add((entry.object_id, entry.allocation_site, entry.field_offset, entry.field_size, entry.kind))
        replacements.append(
            PreloadMetadataEntry(
                object_id=object_id,
                object_size=object_size,
                field_id=f"{object_id}:coalesced_0_{prefix_size:x}",
                field_offset=0,
                field_size=prefix_size,
                kind=array_kind,
                confidence=confidence,
                source="coalesced_indexed_subfields",
                reason="coalesced binary-recovered indexed subfields into one array-of-struct field",
                allocation_site=allocation_site,
            )
        )

    if not replacements:
        return entries, skipped

    filtered = [
        entry for entry in entries
        if (entry.object_id, entry.allocation_site, entry.field_offset, entry.field_size, entry.kind) not in remove_keys
    ]
    filtered.extend(replacements)
    return filtered, skipped


def _layout_gap_entries(
    objects: list[dict[str, Any]],
    fields: list[dict[str, Any]],
    *,
    min_object_confidence: float,
    min_field_confidence: float,
    min_layout_gap_size: int,
    split_common_prefix_arrays: bool,
    require_unique_object_size: bool,
) -> tuple[list[PreloadMetadataEntry], list[dict[str, Any]]]:
    fields_by_object: dict[str, list[dict[str, Any]]] = {}
    for field in fields:
        fields_by_object.setdefault(str(field.get("object_id")), []).append(field)

    heap_size_counts: dict[int, int] = {}
    for obj in objects:
        try:
            size = int(obj["size"])
            confidence = float(obj.get("confidence", 0.0))
        except (KeyError, TypeError, ValueError):
            continue
        if obj.get("kind") == "heap" and size > 0 and confidence >= min_object_confidence:
            heap_size_counts[size] = heap_size_counts.get(size, 0) + 1

    entries: list[PreloadMetadataEntry] = []
    skipped: list[dict[str, Any]] = []
    for obj in objects:
        object_id = str(obj.get("id"))
        if obj.get("kind") != "heap":
            continue
        try:
            object_size = int(obj["size"])
            object_confidence = float(obj.get("confidence", 0.0))
        except (KeyError, TypeError, ValueError):
            continue
        allocation_site = _allocation_site(obj)
        if object_size <= 0 or object_confidence < min_object_confidence:
            continue
        if require_unique_object_size and heap_size_counts.get(object_size, 0) > 1:
            skipped.append({
                "object_id": object_id,
                "field": f"{object_id}:layout_gap",
                "reason": "ambiguous heap object size for layout-gap metadata",
            })
            continue

        ordered: list[tuple[int, int, float]] = []
        for field in fields_by_object.get(object_id, []):
            try:
                offset = int(field["offset"])
                size = int(field["size"])
                confidence = float(field.get("confidence", 0.0))
            except (KeyError, TypeError, ValueError):
                continue
            if offset < 0 or size <= 0 or offset + size > object_size:
                continue
            if confidence < min_field_confidence:
                continue
            ordered.append((offset, size, confidence))
        ordered = sorted(set(ordered))
        if not ordered:
            continue

        gaps: list[tuple[int, int, float, int]] = []
        previous_end = 0
        previous_confidence = object_confidence
        for offset, size, confidence in ordered:
            if offset > previous_end:
                gaps.append((
                    previous_end,
                    offset - previous_end,
                    min(previous_confidence, confidence, object_confidence),
                    _adjacent_field_count(ordered, offset),
                ))
            previous_end = max(previous_end, offset + size)
            previous_confidence = min(previous_confidence, confidence)

        for offset, size, confidence, adjacent_field_count in gaps:
            if size < min_layout_gap_size:
                skipped.append({"object_id": object_id, "field": f"{object_id}:gap_{offset:x}", "reason": "layout gap too small"})
                continue
            field_id = f"{object_id}:gap_{offset:x}_{offset + size:x}"
            entries.append(
                PreloadMetadataEntry(
                    object_id=object_id,
                    object_size=object_size,
                    field_id=field_id,
                    field_offset=offset,
                    field_size=size,
                    kind=FIELD_KIND_IDS["array"],
                    confidence=_confidence_byte(confidence),
                    source="layout_gap",
                    reason="binary-recovered heap layout gap before high-confidence field boundary",
                    allocation_site=allocation_site,
                )
            )
            prefix_size = _common_prefix_array_size(size, COMMON_PREFIX_MIN_REMAINDER) if split_common_prefix_arrays else None
            if offset == 0 and adjacent_field_count <= 1 and prefix_size is not None:
                entries.append(
                    PreloadMetadataEntry(
                        object_id=object_id,
                        object_size=object_size,
                        field_id=f"{object_id}:gap_{offset:x}_{offset + prefix_size:x}_common_prefix",
                        field_offset=offset,
                        field_size=prefix_size,
                        kind=FIELD_KIND_IDS["array"],
                        confidence=_confidence_byte(confidence),
                        source="layout_gap_common_prefix",
                        reason="common-size prefix array split inside binary-recovered heap layout gap",
                        allocation_site=allocation_site,
                    )
                )
    return entries, skipped


def _adjacent_field_count(ordered_fields: list[tuple[int, int, float]], boundary: int, window: int = 8) -> int:
    return sum(1 for offset, _size, _confidence in ordered_fields if boundary <= offset < boundary + window)


def _common_prefix_array_size(gap_size: int, min_remainder: int) -> int | None:
    """Return a conservative common array size smaller than a coarse leading gap."""
    if gap_size in COMMON_PREFIX_ARRAY_SIZES:
        return None
    candidates = [
        size for size in COMMON_PREFIX_ARRAY_SIZES
        if size < gap_size and gap_size - size >= min_remainder
    ]
    return max(candidates) if candidates else None


def _load_analysis_dir(analysis_dir: str | Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    analysis = Path(analysis_dir)
    fields_path = analysis / "fields.json"
    accesses_path = analysis / "accesses.json"
    objects_path = analysis / "objects.json"
    if not fields_path.exists():
        raise FileNotFoundError(f"missing {fields_path}; rerun boasan analyze without --compact")
    fields_data = read_json(fields_path)
    objects = fields_data.get("objects")
    if objects is None and objects_path.exists():
        objects = read_json(objects_path).get("objects", [])
    if objects is None:
        objects = []
    accesses: list[dict[str, Any]] = []
    if accesses_path.exists():
        raw_accesses = read_json(accesses_path).get("accesses", [])
        accesses = raw_accesses if isinstance(raw_accesses, list) else []
    raw_fields = fields_data.get("fields", [])
    fields = raw_fields if isinstance(raw_fields, list) else []
    return list(objects), fields, accesses


def _entry_to_dict(entry: PreloadMetadataEntry) -> dict[str, Any]:
    return entry.__dict__.copy()


def write_preload_metadata(
    entries: list[PreloadMetadataEntry],
    metadata_path: str | Path,
    summary_path: str | Path,
    *,
    skipped: list[dict[str, Any]] | None = None,
    analysis_dir: str | Path | None = None,
    min_field_size: int = 4,
    coalesce_indexed_subfields: bool = True,
    allow_field_evidence_entries: bool = True,
) -> PreloadMetadataResult:
    metadata = Path(metadata_path)
    summary = Path(summary_path)
    metadata.parent.mkdir(parents=True, exist_ok=True)
    summary.parent.mkdir(parents=True, exist_ok=True)

    with metadata.open("w", encoding="utf-8") as handle:
        handle.write("# [allocation_site_hex] object_size field_offset field_size kind confidence\n")
        for entry in entries:
            if entry.allocation_site is None:
                handle.write(
                    f"{entry.object_size} {entry.field_offset} {entry.field_size} "
                    f"{entry.kind} {entry.confidence}\n"
                )
            else:
                handle.write(
                    f"0x{entry.allocation_site:x} {entry.object_size} {entry.field_offset} "
                    f"{entry.field_size} {entry.kind} {entry.confidence}\n"
                )

    result = PreloadMetadataResult(
        metadata_path=str(metadata),
        summary_path=str(summary),
        entry_count=len(entries),
        entries=list(entries),
        skipped=list(skipped or []),
    )
    write_json(summary, {
        "analysis_dir": str(analysis_dir) if analysis_dir is not None else None,
        "metadata_path": result.metadata_path,
        "entry_count": result.entry_count,
        "entries": [_entry_to_dict(entry) for entry in entries],
        "skipped_count": len(result.skipped),
        "skipped": result.skipped[:200],
        "policy": {
            "object_kind": "heap",
            "min_object_confidence": 0.8,
            "field_kind": "array",
            "min_field_confidence": 0.8,
            "min_field_size": min_field_size,
            "requires_known_object_and_field_size": True,
            "requires_bulk_string_evidence": True,
            "allows_field_evidence_entries": allow_field_evidence_entries,
            "layout_gap_inference": any(entry.source == "layout_gap" for entry in entries),
            "layout_gap_common_prefix_inference": any(entry.source == "layout_gap_common_prefix" for entry in entries),
            "indexed_subfield_coalescing": coalesce_indexed_subfields,
            "coalesced_indexed_subfield_inference": any(entry.source == "coalesced_indexed_subfields" for entry in entries),
        },
        "metadata_format": "[allocation_site_hex] object_size field_offset field_size kind confidence",
    })
    return result


def generate_preload_metadata(
    analysis_dir: str | Path,
    metadata_path: str | Path,
    summary_path: str | Path,
    *,
    require_bulk_string_evidence: bool = True,
    include_layout_gaps: bool = False,
    min_field_size: int = 4,
    min_layout_gap_size: int = 32,
    split_common_prefix_arrays: bool = True,
    require_unique_object_size_for_layout_gaps: bool = True,
    coalesce_indexed_subfields: bool = True,
    allow_field_evidence_entries: bool = True,
) -> PreloadMetadataResult:
    objects, fields, accesses = _load_analysis_dir(analysis_dir)
    entries, skipped = build_preload_metadata_entries(
        objects,
        fields,
        accesses,
        require_bulk_string_evidence=require_bulk_string_evidence,
        include_layout_gaps=include_layout_gaps,
        min_field_size=min_field_size,
        min_layout_gap_size=min_layout_gap_size,
        split_common_prefix_arrays=split_common_prefix_arrays,
        require_unique_object_size_for_layout_gaps=require_unique_object_size_for_layout_gaps,
        coalesce_indexed_subfields=coalesce_indexed_subfields,
        allow_field_evidence_entries=allow_field_evidence_entries,
    )
    return write_preload_metadata(
        entries,
        metadata_path,
        summary_path,
        skipped=skipped,
        analysis_dir=analysis_dir,
        min_field_size=min_field_size,
        coalesce_indexed_subfields=coalesce_indexed_subfields,
        allow_field_evidence_entries=allow_field_evidence_entries,
    )
