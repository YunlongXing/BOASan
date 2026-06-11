from boasan.juliet_batch import _select_cwe122_cwe805_heap_struct


def test_batch_selector_keeps_cwe122_heap_struct_and_skips_class():
    cases = [
        {
            "id": "struct",
            "cwe": "CWE122",
            "object_kind": "heap",
            "functional_variant": "c_CWE805_struct_memcpy",
        },
        {
            "id": "class",
            "cwe": "CWE122",
            "object_kind": "heap",
            "functional_variant": "cpp_CWE805_class_memcpy",
        },
        {
            "id": "stack_struct",
            "cwe": "CWE121",
            "object_kind": "stack",
            "functional_variant": "c_CWE805_struct_loop",
        },
    ]

    selected = _select_cwe122_cwe805_heap_struct(cases)

    assert [case["id"] for case in selected] == ["struct"]
