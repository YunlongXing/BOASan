from boasan.analysis_options import AnalysisOptions, select_analysis_functions
from boasan.ir import Function, Instruction


def _function(start: int, count: int) -> Function:
    instructions = [
        Instruction(
            address=start + index,
            size=1,
            mnemonic="nop",
            op_str="",
        )
        for index in range(count)
    ]
    return Function(start=start, end=start + count, instructions=instructions, name=f"fn_{start:x}")


def test_select_analysis_functions_skips_large_functions_and_tracks_budget():
    small = _function(0x1000, 3)
    large = _function(0x2000, 6)

    budget = select_analysis_functions(
        [small, large],
        AnalysisOptions(max_function_instructions=5, max_analyzed_instructions=10),
    )

    assert budget.selected == [small]
    assert budget.degraded is True
    assert budget.total_instruction_count == 9
    assert budget.analyzed_instruction_count == 3
    assert budget.to_dict()["skipped_function_count"] == 1
    assert budget.skipped[0].name == "fn_2000"
