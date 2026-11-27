import json
import subprocess

import pytest

from boasan.backends import e9patch_backend
from boasan.backends.e9patch_backend import (
    build_e9_bulk_check_rules,
    build_e9_call_check_rules,
    build_e9_trap_rules,
    build_e9patch_rules,
    collect_e9_bulk_check_points,
    collect_e9_call_check_points,
    render_e9_call_helper_c,
    render_e9tool_command,
    write_backend_outputs,
    write_e9_trap_patch_outputs,
)
from boasan.backends.trap_backend import TrapPatchPoint


@pytest.mark.parametrize("transfer", ["call", "jmp"])
def test_heaparg_plt_bulk_transfer_uses_live_field_pointer(tmp_path, monkeypatch, transfer):
    analysis = tmp_path / "analysis"
    analysis.mkdir()
    (analysis / "disasm.json").write_text(json.dumps({
        "binary": {"path": str(tmp_path / "native")},
        "instructions": [
            {"address": 0x2000, "mnemonic": "add", "op_str": "rdi, 0x10",
             "operands": [{"kind": "reg", "reg": "rdi"}, {"kind": "imm", "imm": 16}]},
            {"address": 0x2004, "mnemonic": transfer, "op_str": "0x1000",
             "operands": [{"kind": "imm", "imm": 0x1000}]},
        ],
    }))
    monkeypatch.setattr(e9patch_backend, "_plt_target_map", lambda _path: {0x1000: "memcpy"})
    layout = {
        "object_id": "heaparg:copy_text:rdi:0x1234",
        "function": "copy_text",
        "object_size": 56,
        "fields": [{"offset": 48, "size": 4, "kind": "scalar"}],
        "array_fields": [],
        "init_field_size": None,
    }
    points = e9patch_backend._heaparg_plt_bulk_fallback_points(
        analysis, {"copy_text": layout}, {},
        [{"start": 0x2000, "end": 0x2009, "name": "copy_text"}], set(),
    )

    assert len(points) == 1
    assert points[0].instr_addr == 0x2004
    assert (points[0].field_offset, points[0].field_size) == (16, 32)
    assert (points[0].object_base_expr, points[0].object_base_adjust) == ("rdi", 16)


def test_call_helper_reads_cfg_proven_stack_base():
    trap = TrapPatchPoint(
        address=0x401234, file_offset=0x1234, instruction_size=3,
        access_size=1, operation="store", base_reg="rax", index_reg="none",
        scale=1, disp=0, imm=1, value_reg="none", target_reg="none",
        site="trap_0x401234", instruction="mov byte ptr [rax], 1",
        reason="indexed access into array field", field_offset=8, field_size=16,
    )
    point = e9patch_backend.E9CallCheckPoint(
        trap_point=trap, object_size=64, field_offset=8, field_size=16,
        helper="boasan_e9_check_test", asm=trap.instruction,
        object_base_expr="rbp", object_base_stack_disp=-24,
    )
    rule = build_e9_call_check_rules([point])[0]
    assert "boasan_e9_check_test((static)addr, rbp, &mem[0], mem[0].size, asm)" in rule.patch
    assert "base_stack_disp=-24" in rule.args
    helper = render_e9_call_helper_c([point], e9_stdlib="/tmp/e9stdlib.c")
    assert "*(const uintptr_t *)((uintptr_t)frame + (intptr_t)-24)" in helper


def _plan():
    return {
        "field_metadata": [
            {
                "object_id": "heap:1000",
                "symbol": "boasan_fields_heap_1000",
                "fields": [
                    {"offset": 0, "size": 16, "kind": "array", "confidence": 90},
                    {"offset": 16, "size": 4, "kind": "scalar", "confidence": 80},
                ],
            }
        ],
        "points": [
            {
                "instr_addr": 0x1010,
                "kind": "field_check",
                "before_or_after": "before",
                "runtime_call": "boasan_check_field",
                "args": ["rbx", "64", "0", "16", "[rbx+rcx]", "1", "1", '"0x1010"'],
                "reason": "indexed access into array field",
            },
            {
                "instr_addr": 0x1000,
                "kind": "object_register",
                "before_or_after": "after",
                "runtime_call": "boasan_register_object",
                "args": ["rax", "20", "boasan_fields_heap_1000", "2"],
                "reason": "register heap object",
            },
        ]
    }


def test_build_e9patch_rules_and_command():
    rules = build_e9patch_rules(_plan())

    assert rules[0].match == "addr == 0x1010"
    assert rules[0].patch.startswith("call[naked] entry@boasan_e9_field_check")
    assert rules[1].helper.startswith("boasan_e9_object_register")

    command = render_e9tool_command("a.out", "patched", rules, helper_object="helpers.o")
    assert "e9tool" in command
    assert "-M 'addr == 0x1010'" in command
    assert "-P 'call[naked] entry@boasan_e9_field_check_1010_0'" in command


def test_build_e9patch_trap_rules():
    rules = build_e9patch_rules(_plan(), mode="trap")

    assert rules[0].patch == "replace trap"
    assert rules[0].mode == "trap"
    assert rules[0].support_level == "trap_rule_scaffold"


def test_write_backend_outputs(tmp_path):
    plan_path = tmp_path / "instrumentation_plan.json"
    plan_path.write_text(json.dumps(_plan()), encoding="utf-8")

    rules = write_backend_outputs(
        plan_path,
        binary="a.out",
        output_binary="patched",
        rules_out=tmp_path / "rules.json",
        helper_out=tmp_path / "helpers.c",
        script_out=tmp_path / "apply.sh",
    )

    assert len(rules) == 2
    assert "boasan_e9_field_check" in (tmp_path / "helpers.c").read_text(encoding="utf-8")
    assert "boasan_fields_heap_1000" in (tmp_path / "helpers.c").read_text(encoding="utf-8")
    assert "BOASAN_FIELD_ARRAY" in (tmp_path / "helpers.c").read_text(encoding="utf-8")
    assert "addr == 0x1010" in (tmp_path / "rules.e9").read_text(encoding="utf-8")
    assert "e9tool" in (tmp_path / "apply.sh").read_text(encoding="utf-8")
    manifest = json.loads((tmp_path / "e9patch_backend_manifest.json").read_text(encoding="utf-8"))
    assert manifest["rule_count"] == 2
    assert manifest["requires_manual_validation"] is True


def test_write_trap_backend_outputs(tmp_path):
    plan_path = tmp_path / "instrumentation_plan.json"
    plan_path.write_text(json.dumps(_plan()), encoding="utf-8")

    rules = write_backend_outputs(
        plan_path,
        binary="a.out",
        output_binary="patched",
        rules_out=tmp_path / "rules.json",
        helper_out=tmp_path / "helpers.c",
        script_out=tmp_path / "apply.sh",
        mode="trap",
    )

    assert len(rules) == 2
    assert "replace trap" in (tmp_path / "rules.e9").read_text(encoding="utf-8")
    assert "BOASAN_TRAP_METADATA" in (tmp_path / "apply.sh").read_text(encoding="utf-8")


def _trap_point():
    return TrapPatchPoint(
        address=0x401010,
        file_offset=0x1010,
        instruction_size=4,
        access_size=1,
        operation="store",
        base_reg="rdi",
        index_reg="rax",
        scale=1,
        disp=0,
        imm=0x41,
        value_reg="none",
        target_reg="none",
        site="trap_0x401010",
        instruction="mov byte ptr [rdi + rax], 0x41",
        reason="indexed access into array field",
    )


def test_build_e9_trap_rules_from_trap_points():
    rules = build_e9_trap_rules([_trap_point()])

    assert rules[0].match == "addr == 0x401010"
    assert rules[0].patch == "replace trap"
    assert rules[0].kind == "trap_field_check"


def test_write_e9_trap_patch_outputs_invokes_e9tool(tmp_path, monkeypatch):
    binary = tmp_path / "a.out"
    binary.write_bytes(b"\x7fELF")
    analysis = tmp_path / "analysis"
    analysis.mkdir()

    monkeypatch.setattr(e9patch_backend, "collect_trap_patch_points", lambda *_args: ([_trap_point()], []))

    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        output = tmp_path / "patched"
        output.write_bytes(b"patched")
        return subprocess.CompletedProcess(argv, 0, stdout="ok\n", stderr="")

    monkeypatch.setattr(e9patch_backend.subprocess, "run", fake_run)

    manifest = write_e9_trap_patch_outputs(
        binary=binary,
        analysis_dir=analysis,
        output_binary=tmp_path / "patched",
        metadata_path=tmp_path / "boasan_e9.meta",
        rules_out=tmp_path / "e9_rules.json",
        script_out=tmp_path / "apply.sh",
        e9tool="/opt/e9/e9tool",
        extra_options=["-100"],
    )

    assert manifest["patch_count"] == 1
    assert manifest["apply_result"]["applied"] is True
    assert calls[0][0][:3] == ["/opt/e9/e9tool", "--syntax=intel", "-100"]
    assert "replace trap" in (tmp_path / "e9_rules.e9").read_text(encoding="utf-8")
    assert "401010 4 1 store rdi rax 1 0 41 none none trap_0x401010" in (tmp_path / "boasan_e9.meta").read_text(encoding="utf-8")
    saved_manifest = json.loads((tmp_path / "e9patch_trap_manifest.json").read_text(encoding="utf-8"))
    assert saved_manifest["support_level"] == "e9tool_replace_trap"


def test_bulk_call_helper_rules_use_runtime_string_length_inside_helper(tmp_path):
    analysis = tmp_path / "analysis"
    analysis.mkdir()
    (analysis / "objects.json").write_text(
        json.dumps(
            {
                "objects": [
                    {
                        "id": "heaparg:copy_name:rdi:0x401000",
                        "kind": "heap",
                        "base_expr": "rdi",
                        "size": 32,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "fields.json").write_text(
        json.dumps(
            {
                "fields": [
                    {
                        "object_id": "heaparg:copy_name:rdi:0x401000",
                        "offset": 0,
                        "size": 8,
                        "kind": "array",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "accesses.json").write_text(
        json.dumps(
            {
                "accesses": [
                    {
                        "instr_addr": 0x401050,
                        "instruction": "call strcpy",
                        "access_expr": "rdi",
                        "access_size": 0,
                        "object_id": "heaparg:copy_name:rdi:0x401000",
                        "field_id": "heaparg:copy_name:rdi:0x401000:field_0",
                        "static_offset": 0,
                        "is_read": False,
                        "is_write": True,
                        "reason": "strcpy bulk access to field address via rdi",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    points, skipped = collect_e9_bulk_check_points(analysis)
    rules = build_e9_bulk_check_rules(points)
    helper = render_e9_call_helper_c([], e9_stdlib="/opt/e9/examples/stdlib.c", bulk_points=points)

    assert not skipped
    assert len(points) == 1
    assert "boasan_e9_bulk_401050_0((static)addr, rdi, rsi, asm)" in rules[0].patch
    assert "boasan_e9_strlen((const char *)size_or_src) + 1" in helper
    assert "static uintptr_t boasan_e9_bulk_401050_0_object_base;" in helper
    assert "access_addr >= object_base + object_size" in helper


def test_bulk_call_helper_falls_back_to_heaparg_layout_for_callee_local_output_pointer(tmp_path):
    analysis = tmp_path / "analysis"
    analysis.mkdir()
    (analysis / "objects.json").write_text(
        json.dumps(
            {
                "objects": [
                    {
                        "id": "heaparg:copy_label:rsi:0x401000",
                        "kind": "heap",
                        "base_expr": "[rbp-0x860]",
                        "size": 72,
                        "function": "copy_label",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "fields.json").write_text(
        json.dumps(
            {
                "fields": [
                    {
                        "object_id": "heaparg:copy_label:rsi:0x401000",
                        "offset": 0,
                        "size": 64,
                        "kind": "array",
                        "allow_intra_object_check": True,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "accesses.json").write_text(
        json.dumps(
            {
                "accesses": [
                    {
                        "instr_addr": 0x401683,
                        "instruction": "call memcpy",
                        "access_expr": "rsi",
                        "access_size": 0,
                        "object_id": "stack:copy_label:[rbp-0x868]",
                        "field_id": "stack:copy_label:[rbp-0x868]:field_1e",
                        "static_offset": 30,
                        "is_read": True,
                        "is_write": False,
                        "reason": "memcpy bulk access to field address via rsi",
                        "symbol": "copy_label",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    points, skipped = collect_e9_bulk_check_points(analysis)
    rules = build_e9_bulk_check_rules(points)

    assert not skipped
    assert len(points) == 1
    assert points[0].object_size == 72
    assert points[0].field_size == 64
    assert points[0].pointer_expr == "rdi"
    assert points[0].size_expr == "rdx"
    assert "boasan_e9_bulk_401683_0((static)addr, rdi, rdx, asm)" in rules[0].patch


def test_bulk_call_helper_uses_function_address_when_stripped_symbol_is_unhelpful(tmp_path):
    analysis = tmp_path / "analysis"
    analysis.mkdir()
    (analysis / "objects.json").write_text(
        json.dumps(
            {
                "objects": [
                    {
                        "id": "heaparg:sub_400ffc:rdi:0x401200",
                        "kind": "heap",
                        "base_expr": "[rbp-0x40]",
                        "size": 72,
                        "function": "sub_400ffc",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "fields.json").write_text(
        json.dumps(
            {
                "fields": [
                    {
                        "object_id": "heaparg:sub_400ffc:rdi:0x401200",
                        "offset": 0,
                        "size": 64,
                        "kind": "array",
                        "allow_intra_object_check": True,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "accesses.json").write_text(
        json.dumps(
            {
                "accesses": [
                    {
                        "instr_addr": 0x401050,
                        "instruction": "call memcpy",
                        "access_expr": "rsi",
                        "access_size": 0,
                        "object_id": "stack:sub_401000:[rbp-0x48]",
                        "field_id": "stack:sub_401000:[rbp-0x48]:field_0",
                        "static_offset": 0,
                        "is_read": True,
                        "is_write": False,
                        "reason": "memcpy bulk access to field address via rsi",
                        "symbol": "__gmon_start__",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "disasm.json").write_text(
        json.dumps({"functions": [{"start": 0x401000, "end": 0x401100, "name": "sub_401000"}], "instructions": []}),
        encoding="utf-8",
    )

    points, skipped = collect_e9_bulk_check_points(analysis)
    rules = build_e9_bulk_check_rules(points)

    assert not skipped
    assert len(points) == 1
    assert points[0].reason.endswith("in sub_400ffc")
    assert "boasan_e9_bulk_401050_0((static)addr, rdi, rdx, asm)" in rules[0].patch


def test_call_helper_selects_heaparg_indexed_instruction_by_function_address(tmp_path, monkeypatch):
    analysis = tmp_path / "analysis"
    analysis.mkdir()
    binary = tmp_path / "a.out"
    binary.write_bytes(b"\x7fELF")
    (analysis / "objects.json").write_text(
        json.dumps(
            {
                "objects": [
                    {
                        "id": "heaparg:sub_401000:rdi:0x401200",
                        "kind": "heap",
                        "base_expr": "[rbp-0x40]",
                        "size": 160,
                        "function": "sub_401000",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "fields.json").write_text(
        json.dumps(
            {
                "fields": [
                    {
                        "object_id": "heaparg:sub_401000:rdi:0x401200",
                        "offset": 0,
                        "size": 128,
                        "kind": "array",
                        "allow_intra_object_check": True,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "accesses.json").write_text(json.dumps({"accesses": []}), encoding="utf-8")
    (analysis / "disasm.json").write_text(
        json.dumps(
            {
                "functions": [{"start": 0x401000, "end": 0x401100, "name": "sub_401000"}],
                "instructions": [
                    {
                        "address": 0x401020,
                        "size": 4,
                        "mnemonic": "mov",
                        "op_str": "rax, qword ptr [rax + rdx*8]",
                        "reads_memory": True,
                        "writes_memory": False,
                        "mem_base": "rax",
                        "mem_index": "rdx",
                        "mem_scale": 8,
                        "mem_disp": 0,
                        "access_size": 8,
                        "function": "__gmon_start__",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(e9patch_backend, "collect_trap_patch_points", lambda *_args: ([], []))

    points, skipped = collect_e9_call_check_points(binary, analysis)

    assert not skipped
    assert len(points) == 1
    assert points[0].trap_point.address == 0x401020
    assert points[0].object_base_expr == "rdi"
    assert points[0].field_size == 128


def test_call_helper_indexed_fallback_skips_stack_indexed_temporaries(tmp_path, monkeypatch):
    analysis = tmp_path / "analysis"
    analysis.mkdir()
    binary = tmp_path / "a.out"
    binary.write_bytes(b"\x7fELF")
    (analysis / "objects.json").write_text(
        json.dumps(
            {
                "objects": [
                    {
                        "id": "heaparg:sub_401000:rdi:0x401200",
                        "kind": "heap",
                        "base_expr": "rdi",
                        "size": 160,
                        "function": "sub_401000",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "fields.json").write_text(
        json.dumps(
            {
                "fields": [
                    {
                        "object_id": "heaparg:sub_401000:rdi:0x401200",
                        "offset": 0,
                        "size": 128,
                        "kind": "array",
                        "allow_intra_object_check": True,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "accesses.json").write_text(json.dumps({"accesses": []}), encoding="utf-8")
    (analysis / "disasm.json").write_text(
        json.dumps(
            {
                "functions": [{"start": 0x401000, "end": 0x401100, "name": "sub_401000"}],
                "instructions": [
                    {
                        "address": 0x401040,
                        "size": 7,
                        "mnemonic": "mov",
                        "op_str": "edx, dword ptr [rbp + rax*4 - 0x840]",
                        "reads_memory": True,
                        "writes_memory": False,
                        "mem_base": "rbp",
                        "mem_index": "rax",
                        "mem_scale": 4,
                        "mem_disp": -0x840,
                        "access_size": 4,
                        "function": "sub_401000",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(e9patch_backend, "collect_trap_patch_points", lambda *_args: ([], []))

    points, skipped = collect_e9_call_check_points(binary, analysis)

    assert not skipped
    assert not points


def test_call_helper_indexed_fallback_skips_lea_address_calculation(tmp_path, monkeypatch):
    analysis = tmp_path / "analysis"
    analysis.mkdir()
    binary = tmp_path / "a.out"
    binary.write_bytes(b"\x7fELF")
    (analysis / "objects.json").write_text(
        json.dumps(
            {
                "objects": [
                    {
                        "id": "heaparg:sub_401000:rsi:0x401200",
                        "kind": "heap",
                        "base_expr": "rsi",
                        "size": 92,
                        "function": "sub_401000",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "fields.json").write_text(
        json.dumps(
            {
                "fields": [
                    {
                        "object_id": "heaparg:sub_401000:rsi:0x401200",
                        "offset": 0,
                        "size": 64,
                        "kind": "array",
                        "allow_intra_object_check": True,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "accesses.json").write_text(json.dumps({"accesses": []}), encoding="utf-8")
    (analysis / "disasm.json").write_text(
        json.dumps(
            {
                "functions": [{"start": 0x401000, "end": 0x401100, "name": "sub_401000"}],
                "instructions": [
                    {
                        "address": 0x401048,
                        "size": 4,
                        "mnemonic": "lea",
                        "op_str": "rax, [r14 + rax*4]",
                        "reads_memory": True,
                        "writes_memory": False,
                        "mem_base": "r14",
                        "mem_index": "rax",
                        "mem_scale": 4,
                        "mem_disp": 0,
                        "access_size": 8,
                        "function": "sub_401000",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(e9patch_backend, "collect_trap_patch_points", lambda *_args: ([], []))

    points, skipped = collect_e9_call_check_points(binary, analysis)

    assert not skipped
    assert not points


def test_call_helper_recovers_optimized_advanced_heaparg_index(tmp_path, monkeypatch):
    analysis = tmp_path / "analysis"
    analysis.mkdir()
    binary = tmp_path / "a.out"
    binary.write_bytes(b"\x7fELF")
    object_id = "heaparg:FPDFAPI_FindEmbeddedCMap_replay:rdi:0x40126f"
    (analysis / "objects.json").write_text(
        json.dumps(
            {
                "objects": [
                    {
                        "id": object_id,
                        "kind": "heap",
                        "base_expr": "rdi",
                        "size": 176,
                        "function": "FPDFAPI_FindEmbeddedCMap_replay",
                        "allocation_site": 0x40126F,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "fields.json").write_text(
        json.dumps(
            {
                "fields": [
                    *[
                        {"object_id": object_id, "offset": offset, "size": 8, "kind": "scalar"}
                        for offset in range(0, 176, 8)
                    ],
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "accesses.json").write_text(json.dumps({"accesses": []}), encoding="utf-8")
    (analysis / "disasm.json").write_text(
        json.dumps(
            {
                "functions": [{"start": 0x4011D0, "end": 0x401240, "name": "FPDFAPI_FindEmbeddedCMap_replay"}],
                "instructions": [
                    {
                        "address": 0x4011D0,
                        "size": 3,
                        "mnemonic": "movsxd",
                        "op_str": "rdx, edx",
                        "operands": [{"kind": "reg", "reg": "rdx"}, {"kind": "reg", "reg": "edx"}],
                        "function": "FPDFAPI_FindEmbeddedCMap_replay",
                    },
                    {
                        "address": 0x4011D3,
                        "size": 4,
                        "mnemonic": "shl",
                        "op_str": "rdx, 4",
                        "operands": [{"kind": "reg", "reg": "rdx"}, {"kind": "imm", "imm": 4}],
                        "function": "FPDFAPI_FindEmbeddedCMap_replay",
                    },
                    {
                        "address": 0x4011D7,
                        "size": 3,
                        "mnemonic": "add",
                        "op_str": "rdi, rdx",
                        "operands": [{"kind": "reg", "reg": "rdi"}, {"kind": "reg", "reg": "rdx"}],
                        "function": "FPDFAPI_FindEmbeddedCMap_replay",
                    },
                    {
                        "address": 0x4011DC,
                        "size": 3,
                        "mnemonic": "mov",
                        "op_str": "r15, qword ptr [rdi]",
                        "reads_memory": True,
                        "writes_memory": False,
                        "mem_base": "rdi",
                        "mem_index": None,
                        "mem_scale": 1,
                        "mem_disp": 0,
                        "access_size": 8,
                        "function": "FPDFAPI_FindEmbeddedCMap_replay",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(e9patch_backend, "collect_trap_patch_points", lambda *_args: ([], []))

    points, skipped = collect_e9_call_check_points(binary, analysis)

    assert not skipped
    assert len(points) == 1
    assert points[0].trap_point.address == 0x4011DC
    assert points[0].field_offset == 0
    assert points[0].field_size == 80
    assert points[0].object_base_expr == "rdi"
    assert points[0].object_base_adjust_expr == "rdx"
    rules = build_e9_call_check_rules(points)
    assert "boasan_e9_check_4011dc_0((static)addr, rdi, rdx, &mem[0], mem[0].size, asm)" in rules[0].patch


def test_call_helper_recovers_stripped_heaparg_linear_array_loads(tmp_path, monkeypatch):
    analysis = tmp_path / "analysis"
    analysis.mkdir()
    binary = tmp_path / "a.out"
    binary.write_bytes(b"\x7fELF")
    (analysis / "objects.json").write_text(
        json.dumps(
            {
                "objects": [
                    {
                        "id": "heaparg:sub_400ffc:rdi:0x401200",
                        "kind": "heap",
                        "base_expr": "rdi",
                        "size": 176,
                        "function": "sub_400ffc",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "fields.json").write_text(
        json.dumps(
            {
                "fields": [
                    {
                        "object_id": "heaparg:sub_400ffc:rdi:0x401200",
                        "offset": 0,
                        "size": 8,
                        "kind": "array",
                        "allow_intra_object_check": True,
                    },
                    {
                        "object_id": "heaparg:sub_400ffc:rdi:0x401200",
                        "offset": 8,
                        "size": 72,
                        "kind": "array",
                        "allow_intra_object_check": True,
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "accesses.json").write_text(json.dumps({"accesses": []}), encoding="utf-8")
    (analysis / "disasm.json").write_text(
        json.dumps(
            {
                "functions": [{"start": 0x401000, "end": 0x401080, "name": "sub_401000"}],
                "instructions": [
                    {
                        "address": 0x401020,
                        "size": 3,
                        "mnemonic": "mov",
                        "op_str": "rax, qword ptr [rax]",
                        "reads_memory": True,
                        "writes_memory": False,
                        "mem_base": "rax",
                        "mem_index": None,
                        "mem_scale": 1,
                        "mem_disp": 0,
                        "access_size": 8,
                        "function": "sub_401000",
                    },
                    {
                        "address": 0x401030,
                        "size": 2,
                        "mnemonic": "mov",
                        "op_str": "eax, dword ptr [rax]",
                        "reads_memory": True,
                        "writes_memory": False,
                        "mem_base": "rax",
                        "mem_index": None,
                        "mem_scale": 1,
                        "mem_disp": 0,
                        "access_size": 4,
                        "function": "sub_401000",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(e9patch_backend, "collect_trap_patch_points", lambda *_args: ([], []))

    points, skipped = collect_e9_call_check_points(binary, analysis)

    assert not skipped
    assert [point.trap_point.address for point in points] == [0x401020, 0x401030]
    assert [(point.field_offset, point.field_size) for point in points] == [(0, 80), (8, 72)]
    assert {point.object_base_expr for point in points} == {"rdi"}


def test_bulk_call_helper_recovers_stripped_strcpy_plt_object_prefix(tmp_path, monkeypatch):
    analysis = tmp_path / "analysis"
    analysis.mkdir()
    binary = tmp_path / "native"
    binary.write_bytes(b"\x7fELF")
    (analysis / "objects.json").write_text(
        json.dumps(
            {
                "objects": [
                    {
                        "id": "heaparg:sub_401000:rdi:0x401200",
                        "kind": "heap",
                        "base_expr": "rdi",
                        "size": 32,
                        "function": "sub_401000",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "fields.json").write_text(
        json.dumps(
            {
                "fields": [
                    {
                        "object_id": "heaparg:sub_401000:rdi:0x401200",
                        "offset": 8,
                        "size": 4,
                        "kind": "scalar",
                        "allow_intra_object_check": False,
                    },
                    {
                        "object_id": "heaparg:sub_401000:rdi:0x401200",
                        "offset": 12,
                        "size": 6,
                        "kind": "array",
                        "allow_intra_object_check": True,
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "accesses.json").write_text(json.dumps({"accesses": []}), encoding="utf-8")
    (analysis / "disasm.json").write_text(
        json.dumps(
            {
                "binary": {"path": str(binary)},
                "functions": [{"start": 0x401000, "end": 0x401080, "name": "sub_401000"}],
                "instructions": [
                    {
                        "address": 0x401040,
                        "size": 5,
                        "mnemonic": "call",
                        "op_str": "0x4010e0",
                        "operands": [{"kind": "imm", "imm": 0x4010e0}],
                        "reads_memory": False,
                        "writes_memory": False,
                        "function": "__gmon_start__",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(e9patch_backend, "_plt_target_map", lambda _path: {0x4010e0: "strcpy"})

    points, skipped = collect_e9_bulk_check_points(analysis)
    rules = build_e9_bulk_check_rules(points)

    assert not skipped
    assert len(points) == 1
    assert points[0].routine == "strcpy"
    assert points[0].field_offset == 0
    assert points[0].field_size == 8
    assert "boasan_e9_bulk_401040_0((static)addr, rdi, 0, rdi, rsi, asm)" in rules[0].patch


def test_bulk_call_helper_recovers_stripped_memcpy_scalar_field_offset(tmp_path, monkeypatch):
    analysis = tmp_path / "analysis"
    analysis.mkdir()
    binary = tmp_path / "native"
    binary.write_bytes(b"\x7fELF")
    (analysis / "objects.json").write_text(
        json.dumps(
            {
                "objects": [
                    {
                        "id": "heaparg:sub_401256:rdi:0x40144b",
                        "kind": "heap",
                        "base_expr": "rdi",
                        "size": 1928,
                        "function": "sub_401256",
                        "allocation_site": 0x40144B,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "fields.json").write_text(
        json.dumps(
            {
                "fields": [
                    {
                        "object_id": "heaparg:sub_401256:rdi:0x40144b",
                        "offset": 0x658,
                        "size": 4,
                        "kind": "scalar",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "accesses.json").write_text(json.dumps({"accesses": []}), encoding="utf-8")
    (analysis / "disasm.json").write_text(
        json.dumps(
            {
                "binary": {"path": str(binary)},
                "functions": [{"start": 0x40125A, "end": 0x401300, "name": "sub_40125a"}],
                "instructions": [
                    {
                        "address": 0x40125E,
                        "mnemonic": "mov",
                        "operands": [
                            {"kind": "mem", "mem_base": "rbp", "mem_index": None, "mem_disp": -0x18},
                            {"kind": "reg", "reg": "rdi"},
                        ],
                    },
                    {
                        "address": 0x4012CB,
                        "mnemonic": "mov",
                        "operands": [
                            {"kind": "reg", "reg": "rdx"},
                            {"kind": "mem", "mem_base": "rbp", "mem_index": None, "mem_disp": -0x18},
                        ],
                    },
                    {
                        "address": 0x4012CF,
                        "mnemonic": "lea",
                        "operands": [
                            {"kind": "reg", "reg": "rcx"},
                            {"kind": "mem", "mem_base": "rdx", "mem_index": None, "mem_disp": 0x658},
                        ],
                    },
                    {
                        "address": 0x4012D9,
                        "mnemonic": "mov",
                        "operands": [{"kind": "reg", "reg": "rdi"}, {"kind": "reg", "reg": "rcx"}],
                    },
                    {
                        "address": 0x4012DC,
                        "mnemonic": "call",
                        "op_str": "0x401140",
                        "operands": [{"kind": "imm", "imm": 0x401140}],
                        "function": "sub_40125a",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(e9patch_backend, "_plt_target_map", lambda _path: {0x401140: "memcpy"})

    points, skipped = collect_e9_bulk_check_points(analysis)

    assert not skipped
    assert len(points) == 1
    assert points[0].routine == "memcpy"
    assert points[0].field_offset == 0x658
    assert points[0].field_size == 4


def test_bulk_call_helper_recovers_stripped_memset_and_strcpy_offsets(tmp_path, monkeypatch):
    analysis = tmp_path / "analysis"
    analysis.mkdir()
    binary = tmp_path / "native"
    binary.write_bytes(b"\x7fELF")
    (analysis / "objects.json").write_text(
        json.dumps(
            {
                "objects": [
                    {
                        "id": "heaparg:sub_401216:rdi:0x401357",
                        "kind": "heap",
                        "base_expr": "rdi",
                        "size": 112,
                        "function": "sub_401216",
                        "allocation_site": 0x401357,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "fields.json").write_text(json.dumps({"fields": []}), encoding="utf-8")
    (analysis / "accesses.json").write_text(json.dumps({"accesses": []}), encoding="utf-8")
    (analysis / "disasm.json").write_text(
        json.dumps(
            {
                "binary": {"path": str(binary)},
                "functions": [{"start": 0x40121A, "end": 0x401280, "name": "sub_40121a"}],
                "instructions": [
                    {
                        "address": 0x401222,
                        "mnemonic": "mov",
                        "operands": [
                            {"kind": "mem", "mem_base": "rbp", "mem_index": None, "mem_disp": -8},
                            {"kind": "reg", "reg": "rdi"},
                        ],
                    },
                    {
                        "address": 0x40122A,
                        "mnemonic": "mov",
                        "operands": [
                            {"kind": "reg", "reg": "rax"},
                            {"kind": "mem", "mem_base": "rbp", "mem_index": None, "mem_disp": -8},
                        ],
                    },
                    {
                        "address": 0x40122E,
                        "mnemonic": "add",
                        "operands": [{"kind": "reg", "reg": "rax"}, {"kind": "imm", "imm": 0x40}],
                    },
                    {
                        "address": 0x401232,
                        "mnemonic": "mov",
                        "operands": [{"kind": "reg", "reg": "edx"}, {"kind": "imm", "imm": 0x20}],
                    },
                    {
                        "address": 0x40123C,
                        "mnemonic": "mov",
                        "operands": [{"kind": "reg", "reg": "rdi"}, {"kind": "reg", "reg": "rax"}],
                    },
                    {
                        "address": 0x40123F,
                        "mnemonic": "call",
                        "op_str": "0x401100",
                        "operands": [{"kind": "imm", "imm": 0x401100}],
                        "function": "sub_40121a",
                    },
                    {
                        "address": 0x401244,
                        "mnemonic": "mov",
                        "operands": [
                            {"kind": "reg", "reg": "rax"},
                            {"kind": "mem", "mem_base": "rbp", "mem_index": None, "mem_disp": -8},
                        ],
                    },
                    {
                        "address": 0x40125A,
                        "mnemonic": "mov",
                        "operands": [{"kind": "reg", "reg": "rdi"}, {"kind": "reg", "reg": "rax"}],
                    },
                    {
                        "address": 0x40125D,
                        "mnemonic": "call",
                        "op_str": "0x4010e0",
                        "operands": [{"kind": "imm", "imm": 0x4010E0}],
                        "function": "sub_40121a",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(e9patch_backend, "_plt_target_map", lambda _path: {0x401100: "memset", 0x4010E0: "strcpy"})

    points, skipped = collect_e9_bulk_check_points(analysis)

    assert not skipped
    assert [(point.routine, point.field_offset, point.field_size) for point in points] == [
        ("memset", 0x40, 0x20),
        ("strcpy", 0, 0x40),
    ]


def test_bulk_call_helper_narrows_object_sized_heaparg_field_from_malloc_memset(tmp_path, monkeypatch):
    analysis = tmp_path / "analysis"
    analysis.mkdir()
    binary = tmp_path / "native"
    binary.write_bytes(b"\x7fELF")
    object_id = "heaparg:sub_4014e0:rdi:0x401693"
    (analysis / "objects.json").write_text(
        json.dumps(
            {
                "objects": [
                    {
                        "id": "heap:0x401693",
                        "kind": "heap",
                        "base_expr": "rdi",
                        "size": 72,
                        "function": "sub_401680",
                        "allocation_site": 0x401693,
                    },
                    {
                        "id": object_id,
                        "kind": "heap",
                        "base_expr": "[rbp-0x848]",
                        "size": 72,
                        "function": "sub_4014e0",
                        "allocation_site": 0x401693,
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "fields.json").write_text(
        json.dumps({"fields": [{"object_id": object_id, "offset": 0, "size": 72, "kind": "array"}]}),
        encoding="utf-8",
    )
    (analysis / "accesses.json").write_text(
        json.dumps(
            {
                "accesses": [
                    {
                        "instr_addr": 0x40159D,
                        "instruction": "call memcpy",
                        "access_expr": "rdi",
                        "access_size": 0,
                        "object_id": object_id,
                        "field_id": f"{object_id}:field_0",
                        "static_offset": 0,
                        "is_read": False,
                        "is_write": True,
                        "reason": "memcpy bulk access to field address via rdi",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "disasm.json").write_text(
        json.dumps(
            {
                "binary": {"path": str(binary)},
                "functions": [{"start": 0x401680, "end": 0x401700, "name": "sub_401680"}],
                "instructions": [
                    {
                        "address": 0x401693,
                        "mnemonic": "call",
                        "op_str": "0x401120",
                        "operands": [{"kind": "imm", "imm": 0x401120}],
                    },
                    {
                        "address": 0x4016A1,
                        "mnemonic": "mov",
                        "operands": [{"kind": "reg", "reg": "edx"}, {"kind": "imm", "imm": 0x40}],
                    },
                    {
                        "address": 0x4016A8,
                        "mnemonic": "mov",
                        "operands": [{"kind": "reg", "reg": "rdi"}, {"kind": "reg", "reg": "rax"}],
                    },
                    {
                        "address": 0x4016AE,
                        "mnemonic": "call",
                        "op_str": "0x4010e0",
                        "operands": [{"kind": "imm", "imm": 0x4010E0}],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(e9patch_backend, "_plt_target_map", lambda _path: {0x401120: "malloc", 0x4010E0: "memset"})

    points, skipped = collect_e9_bulk_check_points(analysis)

    assert not skipped
    assert len(points) == 1
    assert points[0].field_size == 64


def test_bulk_call_helper_expands_tiny_heaparg_field_from_malloc_memset(tmp_path, monkeypatch):
    analysis = tmp_path / "analysis"
    analysis.mkdir()
    binary = tmp_path / "native"
    binary.write_bytes(b"\x7fELF")
    object_id = "heaparg:sub_4014e0:rdi:0x401693"
    (analysis / "objects.json").write_text(
        json.dumps(
            {
                "objects": [
                    {
                        "id": "heap:0x401693",
                        "kind": "heap",
                        "base_expr": "rdi",
                        "size": 72,
                        "function": "sub_401680",
                        "allocation_site": 0x401693,
                    },
                    {
                        "id": object_id,
                        "kind": "heap",
                        "base_expr": "[rbp-0x848]",
                        "size": 72,
                        "function": "sub_4014e0",
                        "allocation_site": 0x401693,
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "fields.json").write_text(
        json.dumps({"fields": [{"object_id": object_id, "offset": 0, "size": 1, "kind": "array"}]}),
        encoding="utf-8",
    )
    (analysis / "accesses.json").write_text(
        json.dumps(
            {
                "accesses": [
                    {
                        "instr_addr": 0x40159D,
                        "instruction": "call memcpy",
                        "access_expr": "rdi",
                        "access_size": 0,
                        "object_id": object_id,
                        "field_id": f"{object_id}:field_0",
                        "static_offset": 0,
                        "is_read": False,
                        "is_write": True,
                        "reason": "memcpy bulk access to field address via rdi",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (analysis / "disasm.json").write_text(
        json.dumps(
            {
                "binary": {"path": str(binary)},
                "functions": [{"start": 0x401680, "end": 0x401700, "name": "sub_401680"}],
                "instructions": [
                    {
                        "address": 0x401693,
                        "mnemonic": "call",
                        "op_str": "0x401120",
                        "operands": [{"kind": "imm", "imm": 0x401120}],
                    },
                    {
                        "address": 0x4016A1,
                        "mnemonic": "mov",
                        "operands": [{"kind": "reg", "reg": "edx"}, {"kind": "imm", "imm": 0x40}],
                    },
                    {
                        "address": 0x4016A8,
                        "mnemonic": "mov",
                        "operands": [{"kind": "reg", "reg": "rdi"}, {"kind": "reg", "reg": "rax"}],
                    },
                    {
                        "address": 0x4016AE,
                        "mnemonic": "call",
                        "op_str": "0x4010e0",
                        "operands": [{"kind": "imm", "imm": 0x4010E0}],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(e9patch_backend, "_plt_target_map", lambda _path: {0x401120: "malloc", 0x4010E0: "memset"})

    points, skipped = collect_e9_bulk_check_points(analysis)

    assert not skipped
    assert len(points) == 1
    assert points[0].field_size == 64


def test_bulk_call_helper_skips_tiny_recovered_fields(tmp_path):
    analysis = tmp_path / "analysis"
    analysis.mkdir()
    (analysis / "objects.json").write_text(
        json.dumps({"objects": [{"id": "heap:0x401000", "kind": "heap", "size": 72}]}),
        encoding="utf-8",
    )
    (analysis / "fields.json").write_text(
        json.dumps({"fields": [{"object_id": "heap:0x401000", "offset": 0, "size": 1, "kind": "array"}]}),
        encoding="utf-8",
    )
    (analysis / "accesses.json").write_text(
        json.dumps(
            {
                "accesses": [
                    {
                        "instr_addr": 0x40159D,
                        "instruction": "call memcpy",
                        "access_expr": "rdi",
                        "access_size": 4,
                        "object_id": "heap:0x401000",
                        "field_id": "heap:0x401000:field_0",
                        "static_offset": 0,
                        "is_read": False,
                        "is_write": True,
                        "reason": "memcpy bulk access to field address via rdi",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    points, skipped = collect_e9_bulk_check_points(analysis)

    assert not points
    assert skipped == [{"address": 0x40159D, "reason": "bulk E9 field size below minimum confidence threshold"}]
