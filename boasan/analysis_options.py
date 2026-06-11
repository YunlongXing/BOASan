from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from .ir import Function


@dataclass(frozen=True)
class AnalysisOptions:
    max_disasm_instructions: int | None = 100000
    max_text_bytes: int | None = 4_000_000
    max_cfg_nodes: int | None = 5000
    max_function_instructions: int | None = 20000
    max_analyzed_instructions: int | None = 250000
    max_access_objects: int | None = 1024
    compact: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class FunctionSkip:
    name: str
    start: int
    end: int
    instruction_count: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class FunctionBudget:
    selected: list[Function]
    skipped: list[FunctionSkip]
    total_instruction_count: int
    analyzed_instruction_count: int
    cfg_omitted_count: int

    @property
    def degraded(self) -> bool:
        return bool(self.skipped)

    def to_dict(self) -> dict[str, Any]:
        return {
            "degraded": self.degraded,
            "total_function_count": len(self.selected) + len(self.skipped),
            "analyzed_function_count": len(self.selected),
            "skipped_function_count": len(self.skipped),
            "total_instruction_count": self.total_instruction_count,
            "analyzed_instruction_count": self.analyzed_instruction_count,
            "skipped_instruction_count": self.total_instruction_count - self.analyzed_instruction_count,
            "cfg_omitted_count": self.cfg_omitted_count,
            "skipped_functions": [item.to_dict() for item in self.skipped[:100]],
        }


def normalize_budget(value: int | None) -> int | None:
    if value is None or value <= 0:
        return None
    return value


def select_analysis_functions(functions: list[Function], options: AnalysisOptions) -> FunctionBudget:
    selected: list[Function] = []
    skipped: list[FunctionSkip] = []
    total_instruction_count = sum(len(function.instructions) for function in functions)
    analyzed_instruction_count = 0
    max_function_instructions = normalize_budget(options.max_function_instructions)
    max_analyzed_instructions = normalize_budget(options.max_analyzed_instructions)

    for function in functions:
        name = function.name or f"sub_{function.start:x}"
        instruction_count = len(function.instructions)
        reason = ""
        if max_function_instructions is not None and instruction_count > max_function_instructions:
            reason = f"function instruction count {instruction_count} exceeds budget {max_function_instructions}"
        elif (
            max_analyzed_instructions is not None
            and analyzed_instruction_count + instruction_count > max_analyzed_instructions
        ):
            reason = (
                f"total analyzed instruction budget {max_analyzed_instructions} "
                f"would be exceeded by {instruction_count} instructions"
            )

        if reason:
            skipped.append(
                FunctionSkip(
                    name=name,
                    start=function.start,
                    end=function.end,
                    instruction_count=instruction_count,
                    reason=reason,
                )
            )
            continue

        selected.append(function)
        analyzed_instruction_count += instruction_count

    cfg_omitted_count = sum(1 for function in functions if function.cfg is None)
    return FunctionBudget(
        selected=selected,
        skipped=skipped,
        total_instruction_count=total_instruction_count,
        analyzed_instruction_count=analyzed_instruction_count,
        cfg_omitted_count=cfg_omitted_count,
    )
