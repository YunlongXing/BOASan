import json

from boasan.dataset_curation import curate_juliet_intra_object_cases, write_juliet_intra_object_dataset


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_curate_juliet_selects_cwe805_struct_and_skips_plain_overflow(tmp_path):
    root = tmp_path / "Juliet"
    base = root / "C" / "testcases" / "CWE122_Heap_Based_Buffer_Overflow" / "s01"
    _write(
        base / "CWE122_Heap_Based_Buffer_Overflow__c_CWE805_struct_loop_01.c",
        """
        #include <stdlib.h>
        typedef struct PacketStruct {
            char header[16];
            int flag;
        } PacketStruct;
        void CWE122_Heap_Based_Buffer_Overflow__c_CWE805_struct_loop_01_bad(void) {
            PacketStruct *data = (PacketStruct *)malloc(sizeof(PacketStruct));
            for (int i = 0; i < 20; i++) {
                data->header[i] = 'A';
            }
            free(data);
        }
        """,
    )
    _write(
        base / "CWE122_Heap_Based_Buffer_Overflow__char_type_overrun_memcpy_01.c",
        """
        #include <string.h>
        void bad(void) {
            char data[16];
            memset(data, 'A', 32);
        }
        """,
    )

    cases = curate_juliet_intra_object_cases(root)

    assert len(cases) == 1
    assert cases[0].cwe == "CWE122"
    assert cases[0].object_kind == "heap"
    assert cases[0].functional_variant == "c_CWE805_struct_loop"
    assert "high_confidence_seed" in cases[0].tags


def test_curate_juliet_groups_multifile_variants_and_writes_manifest(tmp_path):
    root = tmp_path / "Juliet"
    base = root / "C" / "testcases" / "CWE121_Stack_Based_Buffer_Overflow" / "s04"
    _write(
        base / "CWE121_Stack_Based_Buffer_Overflow__CWE805_struct_declare_memcpy_68a.c",
        """
        typedef struct LocalStruct {
            char first[16];
            int second;
        } LocalStruct;
        void badSink(LocalStruct data);
        void bad(void) {
            LocalStruct data;
            badSink(data);
        }
        """,
    )
    _write(
        base / "CWE121_Stack_Based_Buffer_Overflow__CWE805_struct_declare_memcpy_68b.c",
        """
        #include <string.h>
        typedef struct LocalStruct {
            char first[16];
            int second;
        } LocalStruct;
        void badSink(LocalStruct data) {
            memset(data.first, 'A', 32);
        }
        """,
    )

    out = tmp_path / "out"
    cases, summary = write_juliet_intra_object_dataset(root, out, copy_sources=True)

    assert summary["case_count"] == 1
    assert len(cases[0].source_files) == 2
    assert cases[0].flow_variant == "68"
    assert (out / "manifest.json").exists()
    assert (out / "cases.jsonl").exists()
    assert (out / "summary.md").exists()
    assert (out / "cases" / cases[0].id / cases[0].source_files[0]).exists()

    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["summary"]["by_cwe"] == {"CWE121": 1}


def test_curate_juliet_groups_cpp_83_bad_good_and_driver_files(tmp_path):
    root = tmp_path / "Juliet"
    base = root / "C" / "testcases" / "CWE122_Heap_Based_Buffer_Overflow" / "s08"
    _write(
        base / "CWE122_Heap_Based_Buffer_Overflow__c_CWE805_struct_memcpy_83.h",
        """
        typedef struct twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
        """,
    )
    _write(
        base / "CWE122_Heap_Based_Buffer_Overflow__c_CWE805_struct_memcpy_83a.cpp",
        """
        #include "std_testcase.h"
        #include "CWE122_Heap_Based_Buffer_Overflow__c_CWE805_struct_memcpy_83.h"
        namespace CWE122_Heap_Based_Buffer_Overflow__c_CWE805_struct_memcpy_83 {
        void bad();
        }
        """,
    )
    _write(
        base / "CWE122_Heap_Based_Buffer_Overflow__c_CWE805_struct_memcpy_83_bad.cpp",
        """
        #include <stdlib.h>
        #include <string.h>
        typedef struct PacketStruct { char header[16]; int flag; } PacketStruct;
        namespace CWE122_Heap_Based_Buffer_Overflow__c_CWE805_struct_memcpy_83 {
        void bad() {
            PacketStruct *data = (PacketStruct *)malloc(sizeof(PacketStruct));
            memset(data->header, 'A', 20);
            free(data);
        }
        }
        """,
    )
    _write(
        base / "CWE122_Heap_Based_Buffer_Overflow__c_CWE805_struct_memcpy_83_goodG2B.cpp",
        """
        typedef struct PacketStruct { char header[16]; int flag; } PacketStruct;
        """,
    )

    cases = curate_juliet_intra_object_cases(root)

    assert len(cases) == 1
    assert cases[0].flow_variant == "83"
    assert len(cases[0].source_files) == 4
    assert cases[0].language == "c++"


def test_curate_juliet_excludes_struct_array_allocation_overflow(tmp_path):
    root = tmp_path / "Juliet"
    base = root / "testcases" / "CWE122_Heap_Based_Buffer_Overflow" / "s08"
    common = "typedef struct { int x; int y; } twoIntsStruct;\n"
    _write(
        base / "CWE122_Heap_Based_Buffer_Overflow__c_CWE805_struct_memcpy_01.c",
        common + "void bad(void) { twoIntsStruct *data = malloc(50*sizeof(twoIntsStruct)); "
        "twoIntsStruct source[100]; memcpy(data, source, 100*sizeof(twoIntsStruct)); }",
    )
    _write(
        base / "CWE122_Heap_Based_Buffer_Overflow__c_CWE805_struct_loop_01.c",
        common + "void bad(void) { twoIntsStruct *data = malloc(50*sizeof(twoIntsStruct)); "
        "twoIntsStruct source[100]; for (size_t i = 0; i < 100; i++) data[i] = source[i]; }",
    )

    assert curate_juliet_intra_object_cases(root) == []


def test_curate_juliet_excludes_class_array_allocation_overflow(tmp_path):
    root = tmp_path / "Juliet"
    base = root / "testcases" / "CWE122_Heap_Based_Buffer_Overflow" / "s03"
    common = "class TwoIntsClass { public: int x; int y; };\n"
    _write(
        base / "CWE122_Heap_Based_Buffer_Overflow__cpp_CWE805_class_memcpy_01.cpp",
        common + "void bad() { TwoIntsClass *data = new TwoIntsClass[50]; "
        "TwoIntsClass source[100]; memcpy(data, source, 100*sizeof(TwoIntsClass)); }",
    )
    _write(
        base / "CWE122_Heap_Based_Buffer_Overflow__cpp_CWE805_class_loop_01.cpp",
        common + "void bad() { TwoIntsClass *data = new TwoIntsClass[50]; "
        "TwoIntsClass source[100]; for (size_t i = 0; i < 100; i++) data[i] = source[i]; }",
    )

    assert curate_juliet_intra_object_cases(root) == []
