import shutil
import sys

import pytest

from boasan.source_instrumentation import instrument_source_text, run_source_assisted_batch


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_source_instrumentation_adds_object_checks_for_juliet_struct_heap_array():
    source = """
    #include <stdlib.h>
    #include <string.h>
    typedef struct twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
    void bad(void) {
        twoIntsStruct * data;
        data = NULL;
        data = (twoIntsStruct *)malloc(50*sizeof(twoIntsStruct));
        twoIntsStruct source[100];
        memcpy(data, source, 100*sizeof(twoIntsStruct));
        for (int i = 0; i < 100; i++) {
            data[i] = source[i];
        }
        free(data);
    }
    """

    transformed, info = instrument_source_text(source, relative_path="case.c")

    assert info.inserted_registrations == 1
    assert info.inserted_checks == 2
    assert '#include "boasan_rt.h"' in transformed
    assert "boasan_register_object((void *)(data), (uint64_t)(50*sizeof(twoIntsStruct)), NULL, 0);" in transformed
    assert "boasan_check_object((void *)(data), (void *)(data), (uint64_t)(100*sizeof(twoIntsStruct)), 1, \"case.c:10\");" in transformed
    assert "boasan_check_object((void *)(data), (void *)(&(data[i])), (uint64_t)(sizeof(data[i])), 1, \"case.c:12\");" in transformed


def test_source_instrumentation_adds_field_checks_for_array_members():
    source = """
    #include <stdlib.h>
    typedef struct PacketStruct {
        char header[16];
        int flag;
    } PacketStruct;
    void bad(void) {
        PacketStruct *data = (PacketStruct *)malloc(sizeof(PacketStruct));
        for (int i = 0; i < 20; i++) {
            data->header[i] = 'A';
        }
        free(data);
    }
    """

    transformed, info = instrument_source_text(source, relative_path="packet.c")

    assert info.inserted_registrations == 1
    assert info.inserted_checks == 1
    assert "boasan_check_field" in transformed
    assert "offsetof(PacketStruct, header)" in transformed
    assert "sizeof(((PacketStruct *)0)->header)" in transformed
    assert "\"packet.c:10\"" in transformed


def test_source_instrumentation_infers_member_pointer_type_from_malloc_cast():
    source = """
    #include <stdlib.h>
    #include <string.h>
    typedef struct twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
    class BadCase {
        twoIntsStruct * data;
        ~BadCase() {
            data = (twoIntsStruct *)malloc(50*sizeof(twoIntsStruct));
            twoIntsStruct source[100];
            memcpy(data, source, 100*sizeof(twoIntsStruct));
            free(data);
        }
    };
    """

    transformed, info = instrument_source_text(source, relative_path="case.cpp")

    assert info.inserted_registrations == 1
    assert info.inserted_checks == 1
    assert "boasan_check_object((void *)(data), (void *)(data), (uint64_t)(100*sizeof(twoIntsStruct)), 1, \"case.cpp:10\");" in transformed


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="runtime smoke compile uses Linux compiler flags")
def test_source_assisted_batch_compiles_and_reports_boasan(tmp_path):
    if shutil.which("cc") is None:
        pytest.skip("cc is unavailable")

    root = tmp_path / "Juliet"
    base = root / "testcases" / "CWE122_Heap_Based_Buffer_Overflow" / "s08"
    source_rel = "testcases/CWE122_Heap_Based_Buffer_Overflow/s08/CWE122_Heap_Based_Buffer_Overflow__c_CWE805_struct_memcpy_01.c"
    _write(
        base / "CWE122_Heap_Based_Buffer_Overflow__c_CWE805_struct_memcpy_01.c",
        """
        #include <stdlib.h>
        #include <string.h>
        typedef struct twoIntsStruct { int intOne; int intTwo; } twoIntsStruct;
        void CWE122_Heap_Based_Buffer_Overflow__c_CWE805_struct_memcpy_01_bad(void) {
            twoIntsStruct * data;
            data = NULL;
            data = (twoIntsStruct *)malloc(50*sizeof(twoIntsStruct));
            twoIntsStruct source[100];
            memset(source, 0, sizeof(source));
            memcpy(data, source, 100*sizeof(twoIntsStruct));
            free(data);
        }
        int main(void) {
            CWE122_Heap_Based_Buffer_Overflow__c_CWE805_struct_memcpy_01_bad();
            return 0;
        }
        """,
    )
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        """
        {
          "cases": [
            {
              "id": "testcases__CWE122_Heap_Based_Buffer_Overflow__s08__CWE122_Heap_Based_Buffer_Overflow__c_CWE805_struct_memcpy_01",
              "cwe": "CWE122",
              "object_kind": "heap",
              "functional_variant": "c_CWE805_struct_memcpy",
              "flow_variant": "01",
              "primary_file": "%s",
              "source_files": ["%s"],
              "language": "c",
              "sink_apis": ["memcpy"]
            }
          ]
        }
        """
        % (source_rel, source_rel),
        encoding="utf-8",
    )

    results, summary = run_source_assisted_batch(
        manifest,
        root,
        tmp_path / "out",
        keep_build=True,
        compile_timeout=30,
        run_timeout=10,
    )

    assert summary["boasan_reported_count"] == 1
    assert results[0].boasan_reported
    assert "BOASan: intra-object overflow" in results[0].run_log
