from __future__ import annotations

from boasan.backends.trap_backend import _parse_load_target, _parse_store_value


def test_parse_trap_store_immediate_value():
    assert _parse_store_value("mov byte ptr [rax + rcx], 0x41") == (0x41, "none")


def test_parse_trap_store_register_value():
    assert _parse_store_value("mov byte ptr [rax + rcx], dl") == (0, "dl")
    assert _parse_store_value("mov dword ptr [rdi + rsi*4 + 0x20], eax") == (0, "eax")


def test_parse_trap_store_rejects_memory_source():
    assert _parse_store_value("mov byte ptr [rax + rcx], byte ptr [rdx]") is None


def test_parse_trap_load_target_register():
    assert _parse_load_target("mov rax, qword ptr [rdi + rsi*8]") == "rax"
    assert _parse_load_target("mov eax, dword ptr [rdi + rcx*4 + 0x20]") == "eax"
