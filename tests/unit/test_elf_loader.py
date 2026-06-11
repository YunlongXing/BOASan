from boasan.elf_loader import canonical_import_name


def test_canonical_import_name_matches_allocator_and_libc_targets():
    assert canonical_import_name("malloc") == "malloc"
    assert canonical_import_name("memcpy@GLIBC_2.14") == "memcpy"
    assert canonical_import_name("__memcpy_chk") == "memcpy_chk"
    assert canonical_import_name("_Znwm") == "operator new"
    assert canonical_import_name("_Znam") == "operator new"
    assert canonical_import_name("_ZdlPv") == "operator delete"
    assert canonical_import_name("_ZdaPv") == "operator delete"


def test_canonical_import_name_ignores_unrelated_symbols():
    assert canonical_import_name("printf") is None
    assert canonical_import_name("_ZNSt6vectorIiE3fooEv") is None

