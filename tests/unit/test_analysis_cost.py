from __future__ import annotations

from boasan.analysis_cost import AnalysisCostResult, render_analysis_cost_md, summarize_analysis_cost
from boasan.binary_corpus import BinaryCorpusItem


def test_summarize_analysis_cost_reports_time_memory_and_static_counts():
    items = [
        BinaryCorpusItem("a", "bin/a", "EM_X86_64", 64, False, 10, "unknown"),
        BinaryCorpusItem("b", "bin/b", "EM_X86_64", 64, True, 20, "unknown"),
    ]
    results = [
        AnalysisCostResult(
            id="a",
            path="bin/a",
            status="analyzed",
            elapsed_sec=1.0,
            max_rss_kb=102400,
            object_count=2,
            field_count=3,
            instrumentation_point_count=4,
            fatal_check_count=1,
        ),
        AnalysisCostResult(
            id="b",
            path="bin/b",
            status="timeout",
            elapsed_sec=5.0,
            max_rss_kb=204800,
        ),
    ]

    summary = summarize_analysis_cost(items, results)
    md = render_analysis_cost_md(summary)

    assert summary["inventory_count"] == 2
    assert summary["analyzed_count"] == 1
    assert summary["failed_count"] == 1
    assert summary["total_objects"] == 2
    assert summary["elapsed_sec"]["median"] == 1.0
    assert summary["max_rss_kb"]["median"] == 102400
    assert "BOASan Analysis Cost Summary" in md
