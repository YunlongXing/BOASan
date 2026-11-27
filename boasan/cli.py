from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

from .analysis_options import AnalysisOptions, normalize_budget, select_analysis_functions
from .analysis_cost import run_analysis_cost_batch
from .access_analysis import (
    analyze_accesses,
    accesses_to_dict,
    recover_memory_accesses,
    write_accesses_json,
)
from .backends.trap_backend import apply_trap_patch
from .backends.preload_metadata_backend import generate_preload_metadata
from .backends.e9patch_backend import (
    write_backend_outputs as write_e9patch_backend_outputs,
    write_e9_call_patch_outputs,
    write_e9_trap_patch_outputs,
)
from .e9patch_batch import run_e9patch_exact_replay_batch
from .e9patch_diagnosis import diagnose_e9patch_matrix
from .e9patch_matrix import build_e9patch_matrix_configs, run_e9patch_backend_matrix
from .benign_runtime import run_benign_runtime_batch
from .benign_workload import run_benign_workload
from .binary_corpus import run_binary_corpus_batch
from .cve_corpus import run_cve_corpus_batch, write_seed_cve_corpus
from .dataset_curation import DEFAULT_TARGET_CWES, write_juliet_intra_object_dataset
from .disasm import disassemble_and_recover, disassembly_to_dict, write_disasm_json
from .elf_loader import load_elf
from .field_recovery import fields_to_dict, recover_field_candidates, recover_fields, write_fields_json
from .instrumentation import (
    build_instrumentation_plan,
    generate_instrumentation_points,
    instrumentation_plan_to_dict,
    write_instrumentation_plan_json,
    write_instrumentation_plan_md,
)
from .juliet_batch import run_batch as run_juliet_cwe805_batch
from .metadata import AnalysisResult, result_to_dict, write_json
from .ablation_eval import build_ablation_summary, write_ablation_outputs
from .exact_replay import summarize_exact_replay, write_exact_replay_outputs, write_exact_replay_template
from .exact_replay_candidates import write_exact_replay_expansion_plan
from .evaluation_expansion import (
    build_evaluation_expansion_summary,
    write_evaluation_expansion_outputs,
    write_hard_negative_suite,
)
from .field_ground_truth import run_field_ground_truth_eval
from .optimization_matrix import build_matrix_configs, run_optimization_matrix
from .paper_eval import build_paper_eval_summary, write_paper_eval_outputs
from .object_recovery import objects_to_dict, recover_object_candidates, recover_objects, write_objects_json
from .report import render_json, render_pipeline_report, render_text, write_pipeline_report
from .source_instrumentation import run_source_assisted_batch
from .source_available_eval import build_source_available_summary, write_source_available_outputs
from .true_intraobject_experiment import (
    run_true_intraobject_experiment,
    write_true_intraobject_suite,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _binary_dict(image) -> dict[str, object]:
    return {
        "path": image.path,
        "arch": image.arch,
        "entry": image.entry,
        "text_base": image.text_base,
        "text_size": len(image.text_bytes),
        "is_pie": image.is_pie,
    }


def _compact_report_data(image, instructions, functions, objects, fields, accesses, points, analysis_meta):
    high = sum(1 for field in fields if field.confidence >= 0.8)
    medium = sum(1 for field in fields if 0.5 <= field.confidence < 0.8)
    low = sum(1 for field in fields if field.confidence < 0.5)
    return {
        "analysis": analysis_meta,
        "disasm": {
            "binary": _binary_dict(image),
            "instruction_count": len(instructions),
            "function_count": len(functions),
            "functions": [],
            "compact": True,
        },
        "objects": {
            "binary": _binary_dict(image),
            "object_count": len(objects),
            "objects": [],
            "compact": True,
        },
        "fields": {
            "binary": _binary_dict(image),
            "object_count": len(objects),
            "field_count": len(fields),
            "checkable_array_field_count": sum(1 for field in fields if field.allow_intra_object_check),
            "confidence_bands": {"high": high, "medium": medium, "low": low},
            "fields": [],
            "compact": True,
        },
        "accesses": {
            "binary": _binary_dict(image),
            "object_count": len(objects),
            "field_count": len(fields),
            "access_count": len(accesses),
            "check_count": sum(1 for access in accesses if access.needs_check),
            "fatal_check_count": sum(1 for access in accesses if access.fatal_check),
            "optional_warning_count": sum(1 for access in accesses if access.optional_warning),
            "accesses": [],
            "compact": True,
        },
        "instrumentation": instrumentation_plan_to_dict(image, objects, fields, accesses, points),
    }


def _cap_objects_for_access(objects, fields, max_objects: int | None):
    if max_objects is None or max_objects <= 0:
        return objects, {
            "access_object_scope_capped": False,
            "access_object_input_count": len(objects),
            "access_object_analyzed_count": len(objects),
        }
    field_counts: dict[str, int] = {}
    for field in fields:
        field_counts[field.object_id] = field_counts.get(field.object_id, 0) + 1
    objects_with_fields = [obj for obj in objects if field_counts.get(obj.id, 0) > 0]
    if len(objects_with_fields) <= max_objects:
        return objects, {
            "access_object_scope_capped": False,
            "access_object_input_count": len(objects),
            "access_object_analyzed_count": len(objects_with_fields),
        }

    kind_priority = {"heap": 0, "stack": 1, "global": 2, "unknown": 3}
    selected = sorted(
        objects_with_fields,
        key=lambda obj: (
            kind_priority.get(obj.kind, 9),
            -float(obj.confidence or 0.0),
            -field_counts.get(obj.id, 0),
            obj.id,
        ),
    )[:max_objects]
    return selected, {
        "access_object_scope_capped": True,
        "access_object_input_count": len(objects),
        "access_object_with_fields_count": len(objects_with_fields),
        "access_object_analyzed_count": len(selected),
        "access_object_skipped_count": len(objects_with_fields) - len(selected),
    }


def _options_from_args(args: argparse.Namespace, *, compact: bool | None = None) -> AnalysisOptions:
    if getattr(args, "no_analysis_budget", False):
        return AnalysisOptions(
            max_disasm_instructions=None,
            max_text_bytes=None,
            max_cfg_nodes=None,
            max_function_instructions=None,
            max_analyzed_instructions=None,
            max_access_objects=None,
            compact=bool(compact),
        )
    return AnalysisOptions(
        max_disasm_instructions=normalize_budget(getattr(args, "max_disasm_instructions", 100000)),
        max_text_bytes=normalize_budget(getattr(args, "max_text_bytes", 4_000_000)),
        max_cfg_nodes=normalize_budget(getattr(args, "max_cfg_nodes", 5000)),
        max_function_instructions=normalize_budget(getattr(args, "max_function_instructions", 20000)),
        max_analyzed_instructions=normalize_budget(getattr(args, "max_analyzed_instructions", 250000)),
        max_access_objects=normalize_budget(getattr(args, "max_access_objects", 1024)),
        compact=bool(compact if compact is not None else getattr(args, "compact", False)),
    )


def _add_analysis_budget_args(
    parser: argparse.ArgumentParser,
    *,
    max_disasm_instructions: int = 100000,
    max_text_bytes: int = 4_000_000,
    max_cfg_nodes: int = 5000,
    max_function_instructions: int = 20000,
    max_analyzed_instructions: int = 250000,
    max_access_objects: int = 1024,
) -> None:
    parser.add_argument(
        "--max-disasm-instructions",
        type=int,
        default=max_disasm_instructions,
        help="stop disassembly after this many instructions; <=0 disables",
    )
    parser.add_argument(
        "--max-text-bytes",
        type=int,
        default=max_text_bytes,
        help="disassemble at most this many .text bytes; <=0 disables",
    )
    parser.add_argument("--max-cfg-nodes", type=int, default=max_cfg_nodes, help="omit per-function CFGs above this node count; <=0 disables")
    parser.add_argument(
        "--max-function-instructions",
        type=int,
        default=max_function_instructions,
        help="skip high-cost recovery for functions above this instruction count; <=0 disables",
    )
    parser.add_argument(
        "--max-analyzed-instructions",
        type=int,
        default=max_analyzed_instructions,
        help="skip remaining functions after this analyzed-instruction budget; <=0 disables",
    )
    parser.add_argument(
        "--max-access-objects",
        type=int,
        default=max_access_objects,
        help="cap objects considered during access recovery; <=0 disables",
    )
    parser.add_argument("--no-analysis-budget", action="store_true", help="disable large-binary analysis budgets")


def analyze_binary(binary: str | Path, *, min_confidence: float = 0.60) -> AnalysisResult:
    image = load_elf(binary)
    instructions, _functions = disassemble_and_recover(image)
    accesses = analyze_accesses(instructions)
    objects = recover_objects(accesses)
    recover_fields(objects, accesses)
    plan = build_instrumentation_plan(objects, accesses, min_confidence=min_confidence)
    return AnalysisResult(image=image, objects=objects, accesses=accesses, plan=plan)


def run_pipeline(
    binary: str | Path,
    out_dir: str | Path,
    *,
    write_all: bool = True,
    options: AnalysisOptions | None = None,
):
    output = Path(out_dir)
    output.mkdir(parents=True, exist_ok=True)
    options = options or AnalysisOptions()

    image = load_elf(binary)
    instructions, functions = disassemble_and_recover(
        image,
        max_cfg_nodes=options.max_cfg_nodes,
        max_disasm_instructions=options.max_disasm_instructions,
        max_text_bytes=options.max_text_bytes,
    )
    disasm_truncated = bool(
        (options.max_disasm_instructions is not None and len(instructions) >= options.max_disasm_instructions)
        or (options.max_text_bytes is not None and len(image.text_bytes) > options.max_text_bytes)
    )
    budget = select_analysis_functions(functions, options)
    analysis_functions = budget.selected
    analysis_instructions = [
        instruction
        for function in analysis_functions
        for instruction in function.instructions
    ]
    objects = recover_object_candidates(image, analysis_instructions, analysis_functions)
    fields = recover_field_candidates(image, objects, analysis_instructions, analysis_functions)
    access_objects, access_scope_meta = _cap_objects_for_access(objects, fields, options.max_access_objects)
    accesses = recover_memory_accesses(image, access_objects, fields, analysis_instructions, analysis_functions)
    points = generate_instrumentation_points(image, objects, fields, accesses)
    analysis_meta = {
        "options": options.to_dict(),
        "budget": budget.to_dict(),
        "degraded": budget.degraded or disasm_truncated,
        "disasm_truncated": disasm_truncated,
        "disassembled_instruction_count": len(instructions),
        "text_size": len(image.text_bytes),
        **access_scope_meta,
    }
    if access_scope_meta.get("access_object_scope_capped"):
        analysis_meta["degraded"] = True

    write_json(output / "analysis_meta.json", analysis_meta)
    if write_all and not options.compact:
        write_disasm_json(image, instructions, functions, output / "disasm.json")
        write_objects_json(image, objects, output / "objects.json")
        write_fields_json(image, objects, fields, output / "fields.json")
        write_accesses_json(image, objects, fields, accesses, output / "accesses.json")
    write_instrumentation_plan_json(
        image,
        objects,
        fields,
        accesses,
        points,
        output / "instrumentation_plan.json",
    )
    write_instrumentation_plan_md(
        image,
        points,
        output / "instrumentation_plan.md",
        objects,
        fields,
    )

    if options.compact:
        report_data = _compact_report_data(
            image,
            instructions,
            functions,
            objects,
            fields,
            accesses,
            points,
            analysis_meta,
        )
    else:
        report_data = {
            "analysis": analysis_meta,
            "disasm": disassembly_to_dict(image, instructions, functions),
            "objects": objects_to_dict(image, objects),
            "fields": fields_to_dict(image, objects, fields),
            "accesses": accesses_to_dict(image, objects, fields, accesses),
            "instrumentation": instrumentation_plan_to_dict(image, objects, fields, accesses, points),
        }
    return image, instructions, functions, objects, fields, accesses, points, report_data


def _cmd_analyze(args: argparse.Namespace) -> int:
    output = Path(args.out)
    options = _options_from_args(args, compact=args.compact)
    (
        _image,
        _instructions,
        functions,
        objects,
        fields,
        accesses,
        points,
        report_data,
    ) = run_pipeline(args.binary, output, write_all=True, options=options)
    summary = write_pipeline_report(output, report_data)
    print(
        f"wrote BOASan analysis to {output}: "
        f"functions={len(functions)} accesses={len(accesses)} "
        f"objects={len(objects)} fields={len(fields)} points={len(points)} "
        f"skipped_uncertain={summary['skipped_uncertain_case_count']} "
        f"degraded={summary.get('degraded', False)}"
    )
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    summary = write_pipeline_report(args.out)
    print(render_pipeline_report(summary), end="")
    return 0


def _run_script(script_name: str) -> int:
    script = PROJECT_ROOT / "scripts" / script_name
    if not script.exists():
        raise FileNotFoundError(script)
    completed = subprocess.run([str(script)], cwd=str(PROJECT_ROOT), check=False)
    return int(completed.returncode)


def _cmd_build_runtime(_args: argparse.Namespace) -> int:
    return _run_script("build_runtime.sh")


def _cmd_run_synthetic(_args: argparse.Namespace) -> int:
    return _run_script("run_synthetic.sh")


def _cmd_disasm(args: argparse.Namespace) -> int:
    image = load_elf(args.binary)
    instructions, functions = disassemble_and_recover(image)
    write_disasm_json(image, instructions, functions, args.output)
    print(
        f"wrote {args.output}: "
        f"instructions={len(instructions)} functions={len(functions)}"
    )
    return 0


def _cmd_objects(args: argparse.Namespace) -> int:
    image = load_elf(args.binary)
    instructions, functions = disassemble_and_recover(image)
    objects = recover_object_candidates(image, instructions, functions)
    write_objects_json(image, objects, args.output)
    print(f"wrote {args.output}: objects={len(objects)}")
    return 0


def _cmd_fields(args: argparse.Namespace) -> int:
    image = load_elf(args.binary)
    instructions, functions = disassemble_and_recover(image)
    objects = recover_object_candidates(image, instructions, functions)
    fields = recover_field_candidates(image, objects, instructions, functions)
    write_fields_json(image, objects, fields, args.output)
    checkable = sum(1 for field in fields if field.allow_intra_object_check)
    print(f"wrote {args.output}: fields={len(fields)} checkable_arrays={checkable}")
    return 0


def _cmd_accesses(args: argparse.Namespace) -> int:
    image = load_elf(args.binary)
    instructions, functions = disassemble_and_recover(image)
    objects = recover_object_candidates(image, instructions, functions)
    fields = recover_field_candidates(image, objects, instructions, functions)
    accesses = recover_memory_accesses(image, objects, fields, instructions, functions)
    write_accesses_json(image, objects, fields, accesses, args.output)
    print(
        f"wrote {args.output}: accesses={len(accesses)} "
        f"checks={sum(1 for access in accesses if access.needs_check)} "
        f"fatal={sum(1 for access in accesses if access.fatal_check)} "
        f"warnings={sum(1 for access in accesses if access.optional_warning)}"
    )
    return 0


def _cmd_plan(args: argparse.Namespace) -> int:
    image = load_elf(args.binary)
    instructions, functions = disassemble_and_recover(image)
    objects = recover_object_candidates(image, instructions, functions)
    fields = recover_field_candidates(image, objects, instructions, functions)
    accesses = recover_memory_accesses(image, objects, fields, instructions, functions)
    points = generate_instrumentation_points(image, objects, fields, accesses)
    write_instrumentation_plan_json(image, objects, fields, accesses, points, args.json_output)
    write_instrumentation_plan_md(image, points, args.md_output, objects, fields)
    print(
        f"wrote {args.json_output} and {args.md_output}: "
        f"points={len(points)}"
    )
    return 0


def _cmd_instrument_plan(args: argparse.Namespace) -> int:
    output = Path(args.out)
    options = _options_from_args(args, compact=True)
    (
        _image,
        _instructions,
        _functions,
        _objects,
        _fields,
        _accesses,
        points,
        _report_data,
    ) = run_pipeline(args.binary, output, write_all=False, options=options)
    print(f"wrote instrumentation plan to {output}: points={len(points)}")
    return 0


def _cmd_curate_juliet(args: argparse.Namespace) -> int:
    target_cwes = tuple(args.cwe or DEFAULT_TARGET_CWES)
    cases, summary = write_juliet_intra_object_dataset(
        args.root,
        args.out,
        target_cwes=target_cwes,
        min_confidence=args.min_confidence,
        max_cases=args.max_cases,
        copy_sources=args.copy_sources,
    )
    by_cwe = ", ".join(f"{cwe}={count}" for cwe, count in summary.get("by_cwe", {}).items())
    print(
        f"wrote Juliet/SARD intra-object dataset to {args.out}: "
        f"cases={len(cases)}"
        + (f" {by_cwe}" if by_cwe else "")
    )
    return 0


def _cmd_batch_juliet_cwe805(args: argparse.Namespace) -> int:
    _results, summary = run_juliet_cwe805_batch(
        args.manifest,
        args.juliet_root,
        args.out,
        limit=args.limit,
        keep_binaries=args.keep_binaries,
        cc=args.cc,
        cxx=args.cxx,
        compile_timeout=args.compile_timeout,
        analyze_timeout=args.analyze_timeout,
    )
    print(
        f"wrote Juliet CWE122 CWE805 batch stats to {args.out}: "
        f"selected={summary['selected_count']} "
        f"processed={summary['processed_count']} "
        f"analyzed={summary['analyzed_count']} "
        f"compile_failed={summary['compile_failed_count']} "
        f"fatal_cases={summary['cases_with_fatal_checks']}"
    )
    return 0


def _cmd_juliet_source_assisted(args: argparse.Namespace) -> int:
    _results, summary = run_source_assisted_batch(
        args.manifest,
        args.juliet_root,
        args.out,
        limit=args.limit,
        keep_build=args.keep_build,
        cc=args.cc,
        cxx=args.cxx,
        compile_timeout=args.compile_timeout,
        run_timeout=args.run_timeout,
    )
    print(
        f"wrote Juliet source-assisted runtime stats to {args.out}: "
        f"selected={summary['selected_count']} "
        f"processed={summary['processed_count']} "
        f"reports={summary['boasan_reported_count']} "
        f"compile_failed={summary['compile_failed_count']} "
        f"uninstrumented={summary['uninstrumented_count']}"
    )
    return 0


def _cmd_make_true_intraobject(args: argparse.Namespace) -> int:
    manifest = write_true_intraobject_suite(args.out, case_count=args.case_count, field_sizes=args.field_size)
    print(
        f"wrote true intra-object benchmark to {args.out}: "
        f"cases={len(manifest.get('cases', []))}"
    )
    return 0


def _cmd_run_true_intraobject(args: argparse.Namespace) -> int:
    _results, summary = run_true_intraobject_experiment(
        args.suite,
        args.out,
        cc=args.cc,
        compile_timeout=args.compile_timeout,
        run_timeout=args.run_timeout,
        keep_build=not args.clean_build,
    )
    print(
        f"wrote true intra-object experiment to {args.out}: "
        f"cases={summary['case_count']} "
        f"bugs={summary['bug_count']} "
        f"asan_recall={summary['asan']['recall']:.3f} "
        f"preload_recall={summary['boasan_preload']['recall']:.3f} "
        f"trap_recall={summary['boasan_trap_patch']['recall']:.3f} "
        f"oracle_recall={summary['source_oracle']['recall']:.3f}"
    )
    return 0


def _cmd_field_ground_truth(args: argparse.Namespace) -> int:
    summary = run_field_ground_truth_eval(
        args.suite,
        args.out,
        cc=args.cc,
        opts=args.opt,
        pie=args.pie,
        stripped=args.stripped,
        compile_timeout=args.compile_timeout,
        analyze_timeout=args.analyze_timeout,
        limit=args.limit,
    )
    print(
        f"wrote field ground-truth evaluation to {args.out}: "
        f"cases={summary['case_count']} configs={len(summary['configs'])}"
    )
    return 0


def _cmd_trap_patch(args: argparse.Namespace) -> int:
    result = apply_trap_patch(args.binary, args.analysis_dir, args.out, args.metadata)
    print(
        f"wrote trap-patched binary to {result.output_binary}: "
        f"patches={result.patch_count} metadata={result.metadata_path}"
    )
    return 0


def _cmd_preload_metadata(args: argparse.Namespace) -> int:
    result = generate_preload_metadata(
        args.analysis_dir,
        args.metadata,
        args.summary,
        require_bulk_string_evidence=not args.include_indexed_fields,
        include_layout_gaps=args.include_layout_gaps,
        min_field_size=args.min_field_size,
        coalesce_indexed_subfields=not args.no_coalesce_indexed_subfields,
        allow_field_evidence_entries=not args.no_field_evidence_entries,
    )
    print(
        f"wrote BOASan preload metadata to {result.metadata_path}: "
        f"entries={result.entry_count} summary={result.summary_path}"
    )
    return 0


def _cmd_e9patch_backend(args: argparse.Namespace) -> int:
    rules = write_e9patch_backend_outputs(
        args.plan,
        binary=args.binary,
        output_binary=args.output_binary,
        rules_out=args.rules_out,
        helper_out=args.helper_out,
        script_out=args.script_out,
        e9tool=args.e9tool,
        mode=args.mode,
    )
    print(
        f"generated E9Patch backend package: "
        f"rules={len(rules)} mode={args.mode} "
        f"rules_out={args.rules_out} script={args.script_out}"
    )
    return 0


def _cmd_e9_trap_patch(args: argparse.Namespace) -> int:
    manifest = write_e9_trap_patch_outputs(
        binary=args.binary,
        analysis_dir=args.analysis_dir,
        output_binary=args.out,
        metadata_path=args.metadata,
        rules_out=args.rules_out,
        script_out=args.script_out,
        e9tool=args.e9tool,
        apply_patch=not args.no_apply,
        extra_options=args.e9_option or [],
    )
    apply_result = manifest["apply_result"]
    print(
        f"wrote E9Patch trap backend outputs: "
        f"patches={manifest['patch_count']} "
        f"applied={apply_result['applied']} "
        f"returncode={apply_result['returncode']} "
        f"out={manifest['output_binary']} "
        f"metadata={manifest['metadata_path']}"
    )
    if not args.no_apply and apply_result["returncode"] not in (0, None):
        stderr = str(apply_result.get("stderr") or "").strip()
        if stderr:
            print(stderr, file=sys.stderr)
        return int(apply_result["returncode"] or 1)
    return 0


def _cmd_e9_call_patch(args: argparse.Namespace) -> int:
    manifest = write_e9_call_patch_outputs(
        binary=args.binary,
        analysis_dir=args.analysis_dir,
        output_binary=args.out,
        rules_out=args.rules_out,
        helper_out=args.helper_out,
        e9tool=args.e9tool,
        e9compile=args.e9compile,
        e9_stdlib=args.e9_stdlib,
        apply_patch=not args.no_apply,
        extra_options=args.e9_option or [],
        include_bulk=args.include_bulk,
    )
    compile_result = manifest["compile_result"]
    apply_result = manifest["apply_result"]
    print(
        f"wrote E9Patch call-helper backend outputs: "
        f"checks={manifest['check_count']} "
        f"bulk_checks={manifest.get('bulk_check_count', 0)} "
        f"compiled={compile_result['compiled']} "
        f"applied={apply_result['applied']} "
        f"out={manifest['output_binary']} "
        f"helper={manifest['helper_out']}"
    )
    if not args.no_apply:
        if compile_result["returncode"] not in (0, None):
            stderr = str(compile_result.get("stderr") or "").strip()
            if stderr:
                print(stderr, file=sys.stderr)
            return int(compile_result["returncode"] or 1)
        if apply_result["returncode"] not in (0, None):
            stderr = str(apply_result.get("stderr") or "").strip()
            if stderr:
                print(stderr, file=sys.stderr)
            return int(apply_result["returncode"] or 1)
    return 0


def _cmd_e9_exact_batch(args: argparse.Namespace) -> int:
    summary = run_e9patch_exact_replay_batch(
        runs_root=args.runs_root,
        out=args.out,
        e9tool=args.e9tool,
        e9compile=args.e9compile,
        e9_stdlib=args.e9_stdlib,
        e9_options=args.e9_option or [],
        include_bulk=args.include_bulk,
        only=args.only or [],
        timeout=args.timeout,
        force=args.force,
    )
    print(
        f"wrote E9Patch exact replay batch to {args.out}: "
        f"cases={summary['case_count']} "
        f"supported={summary['supported_count']} "
        f"patched={summary['patched_count']} "
        f"reports={summary['report_count']} "
        f"fp={summary['false_positive']} "
        f"fn={summary['false_negative']}"
    )
    return 0


def _cmd_e9_matrix(args: argparse.Namespace) -> int:
    configs = args.config or build_e9patch_matrix_configs(opts=args.opt)
    summary = run_e9patch_backend_matrix(
        runs_root=args.runs_root,
        out=args.out,
        configs=configs,
        e9tool=args.e9tool,
        e9compile=args.e9compile,
        e9_stdlib=args.e9_stdlib,
        e9_options=args.e9_option or [],
        include_bulk=not args.no_include_bulk,
        timeout=args.timeout,
        force=args.force,
    )
    totals = summary["totals"]
    print(
        f"wrote E9Patch backend matrix to {args.out}: "
        f"configs={len(summary['rows'])} "
        f"cases={totals['cases']} "
        f"supported={totals['supported']} "
        f"patched={totals['patched']} "
        f"tp={totals['tp']} fn={totals['fn']} "
        f"fp={totals['fp']} tn={totals['tn']}"
    )
    return 0


def _cmd_e9_diagnose(args: argparse.Namespace) -> int:
    summary = diagnose_e9patch_matrix(args.matrix_dir, args.out)
    print(
        f"wrote E9Patch diagnosis to {args.out}: "
        f"cases={summary['case_count']} "
        f"reasons={len(summary.get('by_reason', {}))}"
    )
    return 0


def _cmd_batch_binaries(args: argparse.Namespace) -> int:
    _items, _results, summary = run_binary_corpus_batch(
        args.root,
        args.out,
        limit=args.limit,
        timeout=args.timeout,
        require_x86_64=not args.include_non_x86_64,
        jobs=args.jobs,
        compact=not args.no_compact,
        max_disasm_instructions=args.max_disasm_instructions,
        max_text_bytes=args.max_text_bytes,
        max_cfg_nodes=args.max_cfg_nodes,
        max_function_instructions=args.max_function_instructions,
        max_analyzed_instructions=args.max_analyzed_instructions,
        max_access_objects=args.max_access_objects,
        no_analysis_budget=args.no_analysis_budget,
    )
    print(
        f"wrote binary corpus batch stats to {args.out}: "
        f"inventory={summary['inventory_count']} "
        f"analyzed={summary['analyzed_count']} "
        f"failed={summary['failed_count']} "
        f"instrumented={summary['cases_with_instrumentation']} "
        f"degraded={summary.get('degraded_count', 0)}"
    )
    return 0


def _cmd_benign_runtime(args: argparse.Namespace) -> int:
    _results, summary = run_benign_runtime_batch(
        root=args.root,
        seed_batch=args.seed_batch,
        out_dir=args.out,
        runtime_library=args.runtime,
        limit=args.limit,
        analyze_timeout=args.analyze_timeout,
        run_timeout=args.run_timeout,
        include_degraded=args.include_degraded,
        prioritize_static_fatal=not args.no_prioritize_static_fatal,
        include_layout_gaps=args.layout_gaps and not args.no_layout_gaps,
        skip_zero_fatal_seed=args.skip_zero_fatal_seed,
    )
    rate = summary.get("boasan_report_rate")
    rate_text = "n/a" if rate is None else f"{rate:.3f}"
    print(
        f"wrote benign runtime FP stats to {args.out}: "
        f"cases={summary['case_count']} "
        f"executed={summary['executed_count']} "
        f"reports={summary['boasan_report_count']} "
        f"report_rate={rate_text}"
    )
    return 0


def _cmd_benign_workload(args: argparse.Namespace) -> int:
    _results, summary = run_benign_workload(
        out_dir=args.out,
        runtime_library=args.runtime,
        limit=args.limit,
        suite=args.suite,
        target_count=args.target_count,
        analyze_timeout=args.analyze_timeout,
        run_timeout=args.run_timeout,
        include_layout_gaps=args.layout_gaps,
    )
    rate = summary.get("boasan_report_rate")
    rate_text = "n/a" if rate is None else f"{rate:.3f}"
    print(
        f"wrote benign workload replay stats to {args.out}: "
        f"cases={summary['case_count']} "
        f"executed={summary['executed_count']} "
        f"with_metadata={summary['with_metadata_count']} "
        f"reports={summary['boasan_report_count']} "
        f"report_rate={rate_text}"
    )
    return 0


def _cmd_collect_cve_candidates(args: argparse.Namespace) -> int:
    manifest = write_seed_cve_corpus(args.out)
    print(
        f"wrote CVE seed corpus to {args.out}: "
        f"cases={len(manifest.get('cases', []))}"
    )
    return 0


def _cmd_run_cve_corpus(args: argparse.Namespace) -> int:
    _cases, _results, summary = run_cve_corpus_batch(
        args.manifest,
        args.out,
        limit=args.limit,
        cc=args.cc,
        compile_timeout=args.compile_timeout,
        analyze_timeout=args.analyze_timeout,
        run_timeout=args.run_timeout,
        compact=not args.no_compact,
        keep_build=not args.clean_build,
    )
    preload_recall = summary["boasan_preload"]["recall"]
    oracle_recall = summary["source_oracle"]["recall"]
    preload_text = "n/a" if preload_recall is None else f"{preload_recall:.3f}"
    oracle_text = "n/a" if oracle_recall is None else f"{oracle_recall:.3f}"
    print(
        f"wrote CVE corpus batch stats to {args.out}: "
        f"cases={summary['case_count']} "
        f"analyzed={summary['analyzed_count']} "
        f"instrumented={summary['cases_with_instrumentation']} "
        f"fatal={summary['cases_with_fatal_checks']} "
        f"preload_recall={preload_text} "
        f"oracle_recall={oracle_text}"
    )
    return 0


def _cmd_paper_eval(args: argparse.Namespace) -> int:
    summary = build_paper_eval_summary(
        true_experiment=args.true_experiment,
        cve_run=args.cve_run,
        benign_batch=args.benign_batch,
        benign_runtime=args.benign_runtime,
        exact_cve_replay=args.exact_cve_replay,
        e9_diagnosis=args.e9_diagnosis,
        measure_overhead=args.measure_overhead,
        overhead_iterations=args.overhead_iterations,
    )
    write_paper_eval_outputs(summary, args.out)
    readiness = summary.get("paper_readiness", {})
    print(
        f"wrote paper evaluation pack to {args.out}: "
        f"binary_backend={readiness.get('has_binary_backend_result')} "
        f"large_fp={readiness.get('has_large_fp_proxy')} "
        f"overhead={readiness.get('has_runtime_overhead')} "
        f"ablation={readiness.get('has_ablation')} "
        f"exact_cve={readiness.get('has_exact_cve_replay')}"
    )
    return 0


def _cmd_source_available_eval(args: argparse.Namespace) -> int:
    summary = build_source_available_summary(
        true_experiment=args.true_experiment,
        cve_run=args.cve_run,
    )
    write_source_available_outputs(summary, args.out)
    rows = summary.get("rows", [])
    print(
        f"wrote source-available comparison to {args.out}: "
        f"datasets={len(summary.get('datasets', []))} rows={len(rows)}"
    )
    return 0


def _cmd_ablation_eval(args: argparse.Namespace) -> int:
    summary = build_ablation_summary(
        true_experiment=args.true_experiment,
        cve_run=args.cve_run,
        source_available=args.source_available,
        exact_replay=args.exact_replay,
        benign_runtime=args.benign_runtime,
    )
    write_ablation_outputs(summary, args.out)
    print(
        f"wrote ablation pack to {args.out}: "
        f"components={len(summary.get('component_rows', []))} "
        f"patterns={len(summary.get('pattern_rows', []))}"
    )
    return 0


def _cmd_optimization_matrix(args: argparse.Namespace) -> int:
    pie_values = None if args.pie == "default" else ([True] if args.pie == "yes" else [False] if args.pie == "no" else [False, True])
    stripped_values = (
        None
        if args.stripped == "default"
        else ([True] if args.stripped == "yes" else [False] if args.stripped == "no" else [False, True])
    )
    configs = build_matrix_configs(opts=args.opt, pie_values=pie_values, stripped_values=stripped_values)
    summary = run_optimization_matrix(
        out_dir=args.out,
        true_suite=args.true_suite,
        cve_manifest=args.cve_manifest,
        configs=configs,
        cc=args.cc,
        cve_limit=args.cve_limit,
        compile_timeout=args.compile_timeout,
        analyze_timeout=args.analyze_timeout,
        run_timeout=args.run_timeout,
        clean_build=args.clean_build,
    )
    print(
        f"wrote optimization matrix to {args.out}: "
        f"configs={len(summary.get('configs', []))} rows={len(summary.get('rows', []))}"
    )
    return 0


def _cmd_exact_replay_template(args: argparse.Namespace) -> int:
    manifest = write_exact_replay_template(args.out)
    print(f"wrote exact replay template to {args.out}: cases={len(manifest.get('cases', []))}")
    return 0


def _cmd_exact_replay_summary(args: argparse.Namespace) -> int:
    summary = summarize_exact_replay(args.manifest)
    write_exact_replay_outputs(summary, args.out)
    print(
        f"wrote exact replay summary to {args.out}: "
        f"verified={summary.get('case_count', 0)} unique_cves={summary.get('unique_cve_count', 0)}"
    )
    return 0


def _cmd_exact_replay_candidates(args: argparse.Namespace) -> int:
    plan = write_exact_replay_expansion_plan(args.out, exact_manifest=args.exact_manifest)
    print(
        f"wrote exact replay expansion candidates to {args.out}: "
        f"verified_unique={plan['verified_unique_cve_count']} "
        f"candidates={plan['candidate_unique_cve_count']} "
        f"projected={plan['projected_unique_cve_count']}"
    )
    return 0


def _cmd_hard_negative_suite(args: argparse.Namespace) -> int:
    manifest = write_hard_negative_suite(args.out)
    print(
        f"wrote hard-negative corner-case suite to {args.out}: "
        f"cases={manifest.get('case_count', 0)}"
    )
    return 0


def _cmd_evaluation_expansion(args: argparse.Namespace) -> int:
    if args.write_hard_negative:
        write_hard_negative_suite(args.hard_negative_out)
    summary = build_evaluation_expansion_summary(
        project_root=PROJECT_ROOT,
        hard_negative_dir=args.hard_negative_out,
        hard_negative_results_dir=args.hard_negative_results,
        public_binary_scale_dir=args.public_binary_scale,
        artifact_smoke_dir=args.artifact_smoke,
    )
    write_evaluation_expansion_outputs(summary, args.out)
    coverage = summary.get("real_world_static_coverage", {})
    hard = summary.get("hard_negative_suite", {})
    print(
        f"wrote evaluation expansion pack to {args.out}: "
        f"real_world_analyzed={coverage.get('analyzed_binaries', 0)} "
        f"hard_negatives={hard.get('case_count', 0)} "
        f"taxonomy={len(summary.get('skipped_taxonomy', []))}"
    )
    return 0


def _cmd_analysis_cost(args: argparse.Namespace) -> int:
    _items, _results, summary = run_analysis_cost_batch(
        args.root,
        args.out,
        limit=args.limit,
        timeout=args.timeout,
        compact=not args.no_compact,
        require_x86_64=not args.include_non_x86_64,
        max_disasm_instructions=normalize_budget(args.max_disasm_instructions),
        max_text_bytes=normalize_budget(args.max_text_bytes),
        max_cfg_nodes=normalize_budget(args.max_cfg_nodes),
        max_function_instructions=normalize_budget(args.max_function_instructions),
        max_analyzed_instructions=normalize_budget(args.max_analyzed_instructions),
        max_access_objects=normalize_budget(args.max_access_objects),
        no_analysis_budget=args.no_analysis_budget,
    )
    elapsed = summary.get("elapsed_sec", {})
    rss = summary.get("max_rss_kb", {})
    print(
        f"wrote analysis cost batch to {args.out}: "
        f"analyzed={summary.get('analyzed_count', 0)} "
        f"failed={summary.get('failed_count', 0)} "
        f"median_sec={elapsed.get('median')} "
        f"median_rss_kb={rss.get('median')}"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="boasan", description="Binary Object-Aware ASan MVP")
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser("analyze", help="analyze an x86-64 ELF binary")
    analyze.add_argument("binary", help="path to the ELF binary")
    analyze.add_argument("--out", default="out", help="output directory")
    analyze.add_argument("--compact", action="store_true", help="skip detailed IR/object/field/access JSON outputs")
    _add_analysis_budget_args(analyze)
    analyze.set_defaults(func=_cmd_analyze)

    report = subparsers.add_parser("report", help="render a report from an analysis output directory")
    report.add_argument("out", help="analysis output directory")
    report.set_defaults(func=_cmd_report)

    build_runtime = subparsers.add_parser("build-runtime", help="build the BOASan C runtime")
    build_runtime.set_defaults(func=_cmd_build_runtime)

    run_synthetic = subparsers.add_parser("run-synthetic", help="build and analyze synthetic benchmarks")
    run_synthetic.set_defaults(func=_cmd_run_synthetic)

    instrument_plan = subparsers.add_parser("instrument-plan", help="generate BOASan instrumentation plan")
    instrument_plan.add_argument("binary", help="path to the ELF binary")
    instrument_plan.add_argument("--out", default="out", help="output directory")
    _add_analysis_budget_args(instrument_plan)
    instrument_plan.set_defaults(func=_cmd_instrument_plan)

    curate_juliet = subparsers.add_parser(
        "curate-juliet",
        help="curate intra-object candidates from an extracted Juliet/SARD C/C++ tree",
    )
    curate_juliet.add_argument("--root", required=True, help="Juliet/SARD root directory")
    curate_juliet.add_argument("--out", default="datasets/juliet-intra-object", help="dataset output directory")
    curate_juliet.add_argument(
        "--cwe",
        action="append",
        help="target CWE prefix, repeatable; default: CWE121 CWE122 CWE124 CWE126 CWE127",
    )
    curate_juliet.add_argument("--min-confidence", type=float, default=0.70, help="minimum curation confidence")
    curate_juliet.add_argument("--max-cases", type=int, default=None, help="limit selected cases")
    curate_juliet.add_argument("--copy-sources", action="store_true", help="copy selected source files into output")
    curate_juliet.set_defaults(func=_cmd_curate_juliet)

    batch_juliet = subparsers.add_parser(
        "batch-juliet-cwe805",
        help="compile/analyze curated CWE122 CWE805 struct heap Juliet cases",
    )
    batch_juliet.add_argument("--manifest", required=True, help="curated Juliet manifest.json")
    batch_juliet.add_argument("--juliet-root", required=True, help="extracted Juliet C root")
    batch_juliet.add_argument("--out", required=True, help="batch output directory")
    batch_juliet.add_argument("--limit", type=int, default=None, help="limit processed cases")
    batch_juliet.add_argument("--keep-binaries", action="store_true", help="keep compiled binaries")
    batch_juliet.add_argument("--cc", default="cc", help="C compiler")
    batch_juliet.add_argument("--cxx", default="c++", help="C++ compiler")
    batch_juliet.add_argument("--compile-timeout", type=int, default=120)
    batch_juliet.add_argument("--analyze-timeout", type=int, default=180)
    batch_juliet.set_defaults(func=_cmd_batch_juliet_cwe805)

    juliet_source = subparsers.add_parser(
        "juliet-source-assisted",
        help="source-assisted Juliet runtime oracle that compiles BOASan checks into selected cases",
    )
    juliet_source.add_argument("--manifest", required=True, help="curated Juliet manifest.json")
    juliet_source.add_argument("--juliet-root", required=True, help="extracted Juliet C root")
    juliet_source.add_argument("--out", required=True, help="source-assisted output directory")
    juliet_source.add_argument("--limit", type=int, default=None, help="limit processed cases")
    juliet_source.add_argument("--keep-build", action="store_true", help="keep transformed sources, objects, and binaries")
    juliet_source.add_argument("--cc", default="cc", help="C compiler")
    juliet_source.add_argument("--cxx", default="c++", help="C++ compiler")
    juliet_source.add_argument("--compile-timeout", type=int, default=120)
    juliet_source.add_argument("--run-timeout", type=int, default=30)
    juliet_source.set_defaults(func=_cmd_juliet_source_assisted)

    true_suite = subparsers.add_parser(
        "make-true-intraobject",
        help="generate a true intra-object heap field-overflow benchmark suite",
    )
    true_suite.add_argument("--out", required=True, help="benchmark suite output directory")
    true_suite.add_argument("--case-count", type=int, default=120, help="number of generated cases; default 120")
    true_suite.add_argument(
        "--field-size",
        action="append",
        type=int,
        help="header field size to include; repeatable. Defaults to a generated size set.",
    )
    true_suite.set_defaults(func=_cmd_make_true_intraobject)

    true_experiment = subparsers.add_parser(
        "run-true-intraobject",
        help="run ASan, BOASan preload backend, and source oracle on a true intra-object suite",
    )
    true_experiment.add_argument("--suite", required=True, help="suite directory containing manifest.json")
    true_experiment.add_argument("--out", required=True, help="experiment output directory")
    true_experiment.add_argument("--cc", default="cc", help="C compiler")
    true_experiment.add_argument("--compile-timeout", type=int, default=60)
    true_experiment.add_argument("--run-timeout", type=int, default=20)
    true_experiment.add_argument("--clean-build", action="store_true", help="remove experiment build directory after running")
    true_experiment.set_defaults(func=_cmd_run_true_intraobject)

    field_truth = subparsers.add_parser(
        "field-ground-truth",
        help="compare binary-recovered objects/fields against a source-layout manifest",
    )
    field_truth.add_argument("--suite", required=True, help="suite directory containing manifest.json")
    field_truth.add_argument("--out", required=True, help="ground-truth evaluation output directory")
    field_truth.add_argument("--cc", default="cc", help="C compiler")
    field_truth.add_argument("--opt", action="append", default=None, help="optimization level, e.g. O0/O1/O2/O3")
    field_truth.add_argument("--pie", action="store_true", help="compile PIE binaries")
    field_truth.add_argument("--stripped", action="store_true", help="strip binaries before analysis")
    field_truth.add_argument("--limit", type=int, default=None, help="limit manifest cases")
    field_truth.add_argument("--compile-timeout", type=int, default=60)
    field_truth.add_argument("--analyze-timeout", type=int, default=120)
    field_truth.set_defaults(func=_cmd_field_ground_truth)

    trap_patch = subparsers.add_parser(
        "trap-patch",
        help="minimal instruction-level backend: replace supported indexed loads/stores with SIGTRAP checks",
    )
    trap_patch.add_argument("--binary", required=True, help="input non-PIE x86-64 ELF binary")
    trap_patch.add_argument("--analysis-dir", required=True, help="BOASan analysis directory containing disasm/accesses JSON")
    trap_patch.add_argument("--out", required=True, help="output patched binary path")
    trap_patch.add_argument("--metadata", required=True, help="output BOASan trap metadata path")
    trap_patch.set_defaults(func=_cmd_trap_patch)

    preload_metadata = subparsers.add_parser(
        "preload-metadata",
        help="generate LD_PRELOAD bulk/string runtime metadata from a detailed binary analysis directory",
    )
    preload_metadata.add_argument("--analysis-dir", required=True, help="analysis directory with fields.json/accesses.json")
    preload_metadata.add_argument("--metadata", required=True, help="output BOASAN_PRELOAD_METADATA sidecar path")
    preload_metadata.add_argument("--summary", required=True, help="output JSON summary path")
    preload_metadata.add_argument(
        "--include-indexed-fields",
        action="store_true",
        help="also emit high-confidence indexed array fields without bulk/string evidence",
    )
    preload_metadata.add_argument(
        "--include-layout-gaps",
        action="store_true",
        help="emit heap array metadata for large binary-recovered gaps before high-confidence field boundaries",
    )
    preload_metadata.add_argument(
        "--min-field-size",
        type=int,
        default=4,
        help="minimum recovered field size to emit in runtime preload metadata",
    )
    preload_metadata.add_argument(
        "--no-coalesce-indexed-subfields",
        action="store_true",
        help="disable conservative coalescing of indexed array-of-struct subfields",
    )
    preload_metadata.add_argument(
        "--no-field-evidence-entries",
        action="store_true",
        help="emit only fields with confirmed bulk/string memory accesses, not field evidence alone",
    )
    preload_metadata.set_defaults(func=_cmd_preload_metadata)

    e9patch_backend = subparsers.add_parser(
        "e9patch-backend",
        help="generate a minimal E9Patch backend package from instrumentation_plan.json",
    )
    e9patch_backend.add_argument("plan", help="path to instrumentation_plan.json")
    e9patch_backend.add_argument("--binary", required=True, help="input binary to patch")
    e9patch_backend.add_argument("--output-binary", default="out/boasan_e9_patched", help="patched binary path")
    e9patch_backend.add_argument("--rules-out", default="out/e9patch_rules.json", help="generated E9 rule JSON")
    e9patch_backend.add_argument("--helper-out", default="out/boasan_e9_helpers.c", help="generated helper C scaffold")
    e9patch_backend.add_argument("--script-out", default="out/e9patch_apply.sh", help="generated apply script")
    e9patch_backend.add_argument("--e9tool", default="e9tool", help="e9tool executable")
    e9patch_backend.add_argument("--mode", choices=["helper-call", "trap"], default="helper-call", help="E9Patch rule generation mode")
    e9patch_backend.set_defaults(func=_cmd_e9patch_backend)

    e9_trap_patch = subparsers.add_parser(
        "e9-trap-patch",
        help="use E9Patch to replace BOASan-supported trap-check instructions and emit BOASAN_TRAP_METADATA",
    )
    e9_trap_patch.add_argument("--binary", required=True, help="input x86-64 ELF binary")
    e9_trap_patch.add_argument("--analysis-dir", required=True, help="BOASan analysis directory containing disasm/accesses JSON")
    e9_trap_patch.add_argument("--out", required=True, help="output E9Patch-rewritten binary path")
    e9_trap_patch.add_argument("--metadata", required=True, help="output BOASAN_TRAP_METADATA path")
    e9_trap_patch.add_argument("--rules-out", required=True, help="output E9Patch trap rules JSON path")
    e9_trap_patch.add_argument("--script-out", required=True, help="output helper apply script path")
    e9_trap_patch.add_argument("--e9tool", default="e9tool", help="e9tool executable")
    e9_trap_patch.add_argument("--e9-option", action="append", default=[], help="extra option to pass to e9tool, e.g. -100")
    e9_trap_patch.add_argument("--no-apply", action="store_true", help="only generate rules/metadata/script; do not invoke e9tool")
    e9_trap_patch.set_defaults(func=_cmd_e9_trap_patch)

    e9_call_patch = subparsers.add_parser(
        "e9-call-patch",
        help="use E9Patch call trampolines to run standalone BOASan field-check helpers before selected memory accesses",
    )
    e9_call_patch.add_argument("--binary", required=True, help="input x86-64 ELF binary")
    e9_call_patch.add_argument("--analysis-dir", required=True, help="BOASan analysis directory containing objects/fields/accesses JSON")
    e9_call_patch.add_argument("--out", required=True, help="output E9Patch-rewritten binary path")
    e9_call_patch.add_argument("--rules-out", required=True, help="output E9Patch call-helper rules JSON path")
    e9_call_patch.add_argument("--helper-out", required=True, help="output E9 helper C path")
    e9_call_patch.add_argument("--e9tool", default="e9tool", help="e9tool executable")
    e9_call_patch.add_argument("--e9compile", default=None, help="e9compile.sh executable")
    e9_call_patch.add_argument("--e9-stdlib", default=None, help="E9Patch examples/stdlib.c path")
    e9_call_patch.add_argument("--e9-option", action="append", default=[], help="extra option to pass to e9tool, e.g. -100")
    e9_call_patch.add_argument("--include-bulk", action="store_true", help="also lower supported bulk/string call-site checks")
    e9_call_patch.add_argument("--no-apply", action="store_true", help="only generate rules/helper; do not compile helper or invoke e9tool")
    e9_call_patch.set_defaults(func=_cmd_e9_call_patch)

    e9_exact_batch = subparsers.add_parser(
        "e9-exact-batch",
        help="run E9Patch call-helper backend across an exact replay runs directory",
    )
    e9_exact_batch.add_argument("--runs-root", required=True, help="directory containing exact replay case run directories")
    e9_exact_batch.add_argument("--out", required=True, help="batch output directory")
    e9_exact_batch.add_argument("--e9tool", default="e9tool", help="e9tool executable")
    e9_exact_batch.add_argument("--e9compile", default=None, help="e9compile.sh executable")
    e9_exact_batch.add_argument("--e9-stdlib", default=None, help="E9Patch examples/stdlib.c path")
    e9_exact_batch.add_argument("--e9-option", action="append", default=[], help="extra option to pass to e9tool")
    e9_exact_batch.add_argument("--include-bulk", action="store_true", help="also lower supported bulk/string call-site checks")
    e9_exact_batch.add_argument("--only", action="append", default=[], help="case-name substring to include; may repeat")
    e9_exact_batch.add_argument("--timeout", type=int, default=10, help="per patched-binary replay timeout")
    e9_exact_batch.add_argument("--force", action="store_true", help="overwrite existing per-case E9Patch outputs")
    e9_exact_batch.set_defaults(func=_cmd_e9_exact_batch)

    e9_matrix = subparsers.add_parser(
        "e9-matrix",
        help="run E9Patch call-helper backend across exact replay optimization/PIE/strip configs",
    )
    e9_matrix.add_argument("--runs-root", required=True, help="matrix runs root containing config subdirectories")
    e9_matrix.add_argument("--out", required=True, help="matrix output directory")
    e9_matrix.add_argument("--config", action="append", default=[], help="explicit config directory name to run; may repeat")
    e9_matrix.add_argument("--opt", action="append", default=["o0", "o1", "o2"], help="optimization level for default config set")
    e9_matrix.add_argument("--e9tool", default="e9tool", help="e9tool executable")
    e9_matrix.add_argument("--e9compile", default=None, help="e9compile.sh executable")
    e9_matrix.add_argument("--e9-stdlib", default=None, help="E9Patch examples/stdlib.c path")
    e9_matrix.add_argument("--e9-option", action="append", default=[], help="extra option to pass to e9tool")
    e9_matrix.add_argument("--no-include-bulk", action="store_true", help="disable bulk/string E9 lowering")
    e9_matrix.add_argument("--timeout", type=int, default=10, help="per patched-binary replay timeout")
    e9_matrix.add_argument("--force", action="store_true", help="overwrite existing per-config outputs")
    e9_matrix.set_defaults(func=_cmd_e9_matrix)

    e9_diagnose = subparsers.add_parser(
        "e9-diagnose",
        help="classify E9Patch exact-replay matrix unsupported/FN outcomes",
    )
    e9_diagnose.add_argument("--matrix-dir", required=True, help="E9Patch matrix output directory")
    e9_diagnose.add_argument("--out", required=True, help="diagnosis output directory")
    e9_diagnose.set_defaults(func=_cmd_e9_diagnose)

    batch_binaries = subparsers.add_parser(
        "batch-binaries",
        help="scan arbitrary x86-64 ELF binaries and run BOASan analysis",
    )
    batch_binaries.add_argument("--root", required=True, help="corpus root to scan")
    batch_binaries.add_argument("--out", required=True, help="batch output directory")
    batch_binaries.add_argument("--limit", type=int, default=None, help="limit binaries")
    batch_binaries.add_argument("--timeout", type=int, default=180, help="per-binary analysis timeout")
    batch_binaries.add_argument("--jobs", type=int, default=1, help="parallel analyze subprocesses")
    batch_binaries.add_argument("--no-compact", action="store_true", help="write full per-binary detailed JSON outputs")
    batch_binaries.add_argument("--include-non-x86-64", action="store_true", help="inventory non-x86-64 ELF too")
    _add_analysis_budget_args(
        batch_binaries,
        max_disasm_instructions=50000,
        max_text_bytes=2_000_000,
        max_cfg_nodes=1,
        max_access_objects=256,
    )
    batch_binaries.set_defaults(func=_cmd_batch_binaries)

    benign_runtime = subparsers.add_parser(
        "benign-runtime",
        help="execute benign binaries under BOASan preload metadata to estimate runtime false positives",
    )
    benign_runtime.add_argument("--root", required=True, help="corpus root used by the seed binary batch")
    benign_runtime.add_argument("--seed-batch", required=True, help="binary batch directory containing case_results.json")
    benign_runtime.add_argument("--out", required=True, help="runtime FP output directory")
    benign_runtime.add_argument("--runtime", required=True, help="path to libboasan_rt.so or preload runtime")
    benign_runtime.add_argument("--limit", type=int, default=100, help="number of seed cases to execute")
    benign_runtime.add_argument("--analyze-timeout", type=int, default=120)
    benign_runtime.add_argument("--run-timeout", type=int, default=5)
    benign_runtime.add_argument("--include-degraded", action="store_true", help="include degraded seed analyses")
    benign_runtime.add_argument(
        "--skip-zero-fatal-seed",
        action="store_true",
        help="count seed cases with fatal_check_count=0 as no-runtime-check benign cases without reanalysis",
    )
    benign_runtime.add_argument(
        "--no-prioritize-static-fatal",
        action="store_true",
        help="sample by path order instead of prioritizing seed cases with static fatal checks",
    )
    benign_runtime.add_argument("--layout-gaps", action="store_true", help="enable layout-gap metadata during runtime FP stress runs")
    benign_runtime.add_argument("--no-layout-gaps", action="store_true", help="deprecated alias; layout-gap metadata is disabled by default")
    benign_runtime.set_defaults(func=_cmd_benign_runtime)

    benign_workload = subparsers.add_parser(
        "benign-workload",
        help="execute fixed benign command workloads under BOASan preload metadata",
    )
    benign_workload.add_argument("--out", required=True, help="workload output directory")
    benign_workload.add_argument(
        "--runtime",
        default=str(PROJECT_ROOT / "build" / "runtime" / "libboasan_rt.so"),
        help="path to libboasan_rt.so or preload runtime",
    )
    benign_workload.add_argument("--limit", type=int, default=None, help="limit workload cases")
    benign_workload.add_argument("--suite", choices=["small", "system", "broad", "apps", "standard"], default="small", help="workload suite to generate")
    benign_workload.add_argument("--target-count", type=int, default=None, help="target number of generated workload cases")
    benign_workload.add_argument("--layout-gaps", action="store_true", help="enable layout-gap metadata during workload FP stress runs")
    benign_workload.add_argument("--analyze-timeout", type=int, default=120)
    benign_workload.add_argument("--run-timeout", type=int, default=10)
    benign_workload.set_defaults(func=_cmd_benign_workload)

    collect_cve = subparsers.add_parser(
        "collect-cve-candidates",
        help="write a starter manifest and CVE-derived harnesses for real-CVE evaluation",
    )
    collect_cve.add_argument("--out", default="datasets/cve", help="CVE corpus output directory")
    collect_cve.set_defaults(func=_cmd_collect_cve_candidates)

    cve_corpus = subparsers.add_parser(
        "run-cve-corpus",
        help="compile/analyze CVE exact-repro or CVE-derived cases from a manifest",
    )
    cve_corpus.add_argument("--manifest", required=True, help="CVE corpus manifest.yaml or manifest.json")
    cve_corpus.add_argument("--out", required=True, help="batch output directory")
    cve_corpus.add_argument("--limit", type=int, default=None, help="limit processed cases")
    cve_corpus.add_argument("--cc", default="cc", help="C compiler")
    cve_corpus.add_argument("--compile-timeout", type=int, default=120)
    cve_corpus.add_argument("--analyze-timeout", type=int, default=180)
    cve_corpus.add_argument("--run-timeout", type=int, default=30)
    cve_corpus.add_argument("--no-compact", action="store_true", help="write full per-case analysis JSON")
    cve_corpus.add_argument("--clean-build", action="store_true", help="remove build artifacts after running")
    cve_corpus.set_defaults(func=_cmd_run_cve_corpus)

    paper_eval = subparsers.add_parser(
        "paper-eval",
        help="aggregate BOASan experiment outputs into paper-style metrics",
    )
    paper_eval.add_argument("--true-experiment", help="directory containing experiment_summary.json")
    paper_eval.add_argument("--cve-run", help="directory containing cve_summary.json and cve_results.json")
    paper_eval.add_argument("--benign-batch", help="optional binary batch directory for benign FP proxy")
    paper_eval.add_argument("--benign-runtime", help="optional benign-runtime directory for runtime FP evidence")
    paper_eval.add_argument("--exact-cve-replay", help="optional exact replay summary/directory to mark exact-CVE evidence")
    paper_eval.add_argument("--e9-diagnosis", help="optional e9-diagnose output directory for patch-backend robustness")
    paper_eval.add_argument("--out", required=True, help="paper evaluation output directory")
    paper_eval.add_argument("--measure-overhead", action="store_true", help="time CVE negative controls under native and BOASan preload")
    paper_eval.add_argument("--overhead-iterations", type=int, default=7, help="timing iterations per negative case")
    paper_eval.set_defaults(func=_cmd_paper_eval)

    source_available = subparsers.add_parser(
        "source-available-eval",
        help="summarize source-required baselines against binary-only BOASan results",
    )
    source_available.add_argument("--true-experiment", help="directory containing experiment_summary.json")
    source_available.add_argument("--cve-run", help="directory containing cve_summary.json and cve_results.json")
    source_available.add_argument("--out", required=True, help="source-available comparison output directory")
    source_available.set_defaults(func=_cmd_source_available_eval)

    ablation = subparsers.add_parser(
        "ablation-eval",
        help="build paper-ready component/evidence ablation tables from existing experiment outputs",
    )
    ablation.add_argument("--true-experiment", help="directory containing experiment_summary.json")
    ablation.add_argument("--cve-run", help="directory containing cve_summary.json and cve_results.json")
    ablation.add_argument("--source-available", help="optional source-available-eval output directory")
    ablation.add_argument("--exact-replay", help="optional exact replay summary or directory")
    ablation.add_argument("--benign-runtime", help="optional benign-runtime output directory")
    ablation.add_argument("--out", required=True, help="ablation output directory")
    ablation.set_defaults(func=_cmd_ablation_eval)

    matrix = subparsers.add_parser(
        "optimization-matrix",
        help="run BOASan experiments across optimization/PIE/stripping configurations",
    )
    matrix.add_argument("--true-suite", help="true-intraobject suite directory containing manifest.json")
    matrix.add_argument("--cve-manifest", help="CVE corpus manifest.yaml or manifest.json")
    matrix.add_argument("--out", required=True, help="optimization matrix output directory")
    matrix.add_argument("--opt", action="append", help="optimization level such as O0/O1/O2/O3; repeatable")
    matrix.add_argument("--pie", choices=["default", "yes", "no", "both"], default="default")
    matrix.add_argument("--stripped", choices=["default", "yes", "no", "both"], default="default")
    matrix.add_argument("--cc", default="cc", help="C compiler")
    matrix.add_argument("--cve-limit", type=int, default=None)
    matrix.add_argument("--compile-timeout", type=int, default=120)
    matrix.add_argument("--analyze-timeout", type=int, default=180)
    matrix.add_argument("--run-timeout", type=int, default=30)
    matrix.add_argument("--clean-build", action="store_true", help="remove per-run build directories after running")
    matrix.set_defaults(func=_cmd_optimization_matrix)

    exact_template = subparsers.add_parser(
        "exact-replay-template",
        help="write a strict exact-CVE replay manifest template",
    )
    exact_template.add_argument("--out", required=True, help="output directory")
    exact_template.set_defaults(func=_cmd_exact_replay_template)

    exact_summary = subparsers.add_parser(
        "exact-replay-summary",
        help="summarize a verified exact-CVE replay manifest for paper-eval",
    )
    exact_summary.add_argument("--manifest", required=True, help="exact replay manifest JSON/YAML")
    exact_summary.add_argument("--out", required=True, help="output directory")
    exact_summary.set_defaults(func=_cmd_exact_replay_summary)

    exact_candidates = subparsers.add_parser(
        "exact-replay-candidates",
        help="write a claim-safe candidate plan for expanding exact CVE replay coverage",
    )
    exact_candidates.add_argument("--out", required=True, help="candidate plan output directory")
    exact_candidates.add_argument(
        "--exact-manifest",
        default=str(PROJECT_ROOT / "datasets" / "exact_replay" / "manifest.json"),
        help="current exact replay manifest",
    )
    exact_candidates.set_defaults(func=_cmd_exact_replay_candidates)

    hard_negative = subparsers.add_parser(
        "hard-negative-suite",
        help="write benign hard-negative corner cases for FP stress testing",
    )
    hard_negative.add_argument("--out", required=True, help="hard-negative suite output directory")
    hard_negative.set_defaults(func=_cmd_hard_negative_suite)

    eval_expansion = subparsers.add_parser(
        "evaluation-expansion",
        help="aggregate expanded evaluation artifacts into paper-facing JSON/Markdown",
    )
    eval_expansion.add_argument("--out", required=True, help="output directory")
    eval_expansion.add_argument(
        "--hard-negative-out",
        default=str(PROJECT_ROOT / "datasets" / "hard_negative"),
        help="hard-negative suite directory",
    )
    eval_expansion.add_argument(
        "--hard-negative-results",
        help="optional hard-negative runtime output directory",
    )
    eval_expansion.add_argument(
        "--public-binary-scale",
        help="optional analysis-cost output directory from scripts/run_public_binary_scale.sh",
    )
    eval_expansion.add_argument(
        "--artifact-smoke",
        help="optional artifact-smoke output directory from scripts/run_artifact_smoke.sh",
    )
    eval_expansion.add_argument(
        "--write-hard-negative",
        action="store_true",
        help="generate/update the hard-negative suite before aggregating",
    )
    eval_expansion.set_defaults(func=_cmd_evaluation_expansion)

    analysis_cost = subparsers.add_parser(
        "analysis-cost",
        help="measure BOASan static-analysis time and memory on a binary corpus",
    )
    analysis_cost.add_argument("--root", required=True, help="corpus root to scan")
    analysis_cost.add_argument("--out", required=True, help="cost output directory")
    analysis_cost.add_argument("--limit", type=int, default=50, help="limit binaries")
    analysis_cost.add_argument("--timeout", type=int, default=180, help="per-binary analysis timeout")
    analysis_cost.add_argument("--no-compact", action="store_true", help="write full per-binary analysis outputs")
    analysis_cost.add_argument("--include-non-x86-64", action="store_true", help="inventory non-x86-64 ELF too")
    _add_analysis_budget_args(
        analysis_cost,
        max_disasm_instructions=50000,
        max_text_bytes=2_000_000,
        max_cfg_nodes=1,
        max_access_objects=256,
    )
    analysis_cost.set_defaults(func=_cmd_analysis_cost)

    disasm = subparsers.add_parser("disasm", help="disassemble .text and write Phase 2 IR JSON")
    disasm.add_argument("binary", help="path to the ELF binary")
    disasm.add_argument("-o", "--output", default="out/disasm.json", help="output JSON path")
    disasm.set_defaults(func=_cmd_disasm)

    objects = subparsers.add_parser("objects", help="recover heap, stack, and global object candidates")
    objects.add_argument("binary", help="path to the ELF binary")
    objects.add_argument("-o", "--output", default="out/objects.json", help="output JSON path")
    objects.set_defaults(func=_cmd_objects)

    fields = subparsers.add_parser("fields", help="recover sanitizer-oriented field candidates")
    fields.add_argument("binary", help="path to the ELF binary")
    fields.add_argument("-o", "--output", default="out/fields.json", help="output JSON path")
    fields.set_defaults(func=_cmd_fields)

    accesses = subparsers.add_parser("accesses", help="identify field-sensitive memory checks")
    accesses.add_argument("binary", help="path to the ELF binary")
    accesses.add_argument("-o", "--output", default="out/accesses.json", help="output JSON path")
    accesses.set_defaults(func=_cmd_accesses)

    plan = subparsers.add_parser("plan", help="generate BOASan instrumentation plan")
    plan.add_argument("binary", help="path to the ELF binary")
    plan.add_argument("--json-output", default="out/instrumentation_plan.json", help="output JSON path")
    plan.add_argument("--md-output", default="out/instrumentation_plan.md", help="output Markdown path")
    plan.set_defaults(func=_cmd_plan)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        print(f"boasan: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
