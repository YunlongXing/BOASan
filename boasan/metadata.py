from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .ir import CheckPlanEntry, ELFImage, MemoryAccess, ObjectLayout, dataclass_to_dict


@dataclass
class AnalysisResult:
    image: ELFImage
    objects: list[ObjectLayout]
    accesses: list[MemoryAccess]
    plan: list[CheckPlanEntry]


def image_summary(image: ELFImage) -> dict[str, Any]:
    return {
        "path": image.path,
        "arch": image.arch,
        "entry": image.entry,
        "text_base": image.text_base,
        "text_size": len(image.text_bytes),
        "is_pie": image.is_pie,
        "is_pic": image.is_pic,
        "executable_sections": [
            {
                "name": section.name,
                "address": section.address,
                "size": section.size,
            }
            for section in image.executable_sections()
        ],
        "symbol_count": len(image.symbols),
        "relocation_count": len(image.relocations),
        "imported_functions": sorted(image.imported_functions),
    }


def result_to_dict(result: AnalysisResult, *, include_accesses: bool = True) -> dict[str, Any]:
    data = {
        "image": image_summary(result.image),
        "object_count": len(result.objects),
        "field_count": sum(len(obj.fields) for obj in result.objects),
        "access_count": len(result.accesses),
        "check_count": len(result.plan),
        "static_violation_count": sum(1 for entry in result.plan if entry.violation_static),
        "objects": dataclass_to_dict(result.objects),
        "plan": dataclass_to_dict(result.plan),
    }
    if include_accesses:
        data["accesses"] = dataclass_to_dict(result.accesses)
    return data


def write_json(path: str | Path, data: Any) -> None:
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def read_json(path: str | Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))
