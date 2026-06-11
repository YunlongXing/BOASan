from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .backends.preload_metadata_backend import generate_preload_metadata
from .metadata import read_json, write_json
from .source_instrumentation import RUNTIME_DIR, instrument_source_text


BOASAN_REPORT = "BOASan: intra-object overflow"
ASAN_REPORT = "ERROR: AddressSanitizer"


@dataclass
class CVECase:
    id: str
    cve_id: str
    mode: str
    project: str
    expected_bug: bool
    intra_object_ground_truth: bool
    source: str | None = None
    binary: str | None = None
    title: str = ""
    vulnerable_version: str | None = None
    fixed_version: str | None = None
    references: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    run_args: list[str] = field(default_factory=list)
    stdin: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    fields: list[dict[str, Any]] = field(default_factory=list)
    notes: str = ""


@dataclass
class CVECaseResult:
    id: str
    cve_id: str
    mode: str
    project: str
    expected_bug: bool
    status: str
    binary: str | None = None
    analysis_dir: str | None = None
    compile_log: str = ""
    analyze_log: str = ""
    function_count: int = 0
    object_count: int = 0
    field_count: int = 0
    high_confidence_array_field_count: int = 0
    instrumentation_point_count: int = 0
    fatal_check_count: int = 0
    boasan_preload_status: str = "not_run"
    boasan_preload_reported: bool = False
    boasan_preload_returncode: int | None = None
    boasan_preload_log: str = ""
    boasan_preload_metadata: str | None = None
    boasan_preload_metadata_entries: int = 0
    boasan_preload_metadata_source: str | None = None
    source_oracle_status: str = "not_run"
    source_oracle_reported: bool = False
    source_oracle_returncode: int | None = None
    source_oracle_log: str = ""
    source_oracle_checks: int = 0
    asan_status: str = "not_run"
    asan_reported: bool = False
    asan_returncode: int | None = None
    asan_log: str = ""


SEED_CVE_CASES: list[dict[str, Any]] = [
    {
        "id": "cve_2022_3628_brcmfmac_derived_overflow",
        "cve_id": "CVE-2022-3628",
        "mode": "derived_harness",
        "project": "linux/brcmfmac",
        "title": "Derived brcmfmac USB event buffer overflow into adjacent callback state",
        "vulnerable_version": "Linux brcmfmac before upstream fix discussion in 2022-10",
        "expected_bug": True,
        "intra_object_ground_truth": True,
        "source": "harnesses/cve_2022_3628_brcmfmac_derived_overflow.c",
        "references": [
            "https://seclists.org/oss-sec/2022/q4/60",
        ],
        "tags": ["kernel-derived", "heap", "memcpy", "function-pointer-adjacent"],
        "fields": [
            {
                "object_type": "struct brcmf_usb_devinfo",
                "field_name": "eventbuf",
                "object_size": 80,
                "field_offset": 0,
                "field_size": 64,
                "kind": 3,
                "confidence": 100,
            }
        ],
        "notes": "CVE-derived userland harness; not an exact kernel-driver replay.",
    },
    {
        "id": "cve_2022_3628_brcmfmac_derived_no_bug",
        "cve_id": "CVE-2022-3628",
        "mode": "negative_control",
        "project": "linux/brcmfmac",
        "title": "Negative control for the brcmfmac-derived layout",
        "expected_bug": False,
        "intra_object_ground_truth": True,
        "source": "harnesses/cve_2022_3628_brcmfmac_derived_no_bug.c",
        "references": [
            "https://seclists.org/oss-sec/2022/q4/60",
        ],
        "tags": ["kernel-derived", "heap", "memcpy", "negative"],
        "fields": [
            {
                "object_type": "struct brcmf_usb_devinfo",
                "field_name": "eventbuf",
                "object_size": 80,
                "field_offset": 0,
                "field_size": 64,
                "kind": 3,
                "confidence": 100,
            }
        ],
    },
    {
        "id": "cve_2023_26075_shannon_msgcodec_derived_overflow",
        "cve_id": "CVE-2023-26075",
        "mode": "derived_harness",
        "project": "samsung/shannon-baseband",
        "title": "Derived NrmmMsgCodec service-area-list field overflow",
        "expected_bug": True,
        "intra_object_ground_truth": True,
        "source": "harnesses/cve_2023_26075_shannon_msgcodec_derived_overflow.c",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2023-26075",
            "http://packetstormsecurity.com/files/171387/Shannon-Baseband-NrmmMsgCodec-Intra-Object-Overflow.html",
        ],
        "tags": ["firmware-derived", "heap", "memmove", "baseband"],
        "fields": [
            {
                "object_type": "struct nrmm_msg_codec",
                "field_name": "service_area_list",
                "object_size": 48,
                "field_offset": 8,
                "field_size": 32,
                "kind": 3,
                "confidence": 100,
            }
        ],
        "notes": "CVE-derived userland harness from public advisory shape; not a vendor firmware exact replay.",
    },
    {
        "id": "cve_2023_26075_shannon_msgcodec_derived_no_bug",
        "cve_id": "CVE-2023-26075",
        "mode": "negative_control",
        "project": "samsung/shannon-baseband",
        "title": "Negative control for the Shannon-derived layout",
        "expected_bug": False,
        "intra_object_ground_truth": True,
        "source": "harnesses/cve_2023_26075_shannon_msgcodec_derived_no_bug.c",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2023-26075",
        ],
        "tags": ["firmware-derived", "heap", "memmove", "negative"],
        "fields": [
            {
                "object_type": "struct nrmm_msg_codec",
                "field_name": "service_area_list",
                "object_size": 48,
                "field_offset": 8,
                "field_size": 32,
                "kind": 3,
                "confidence": 100,
            }
        ],
    },
    {
        "id": "cve_2023_26076_shannon_sm_pco_derived_overflow",
        "cve_id": "CVE-2023-26076",
        "mode": "derived_harness",
        "project": "samsung/shannon-baseband",
        "title": "Derived NrSmPcoCodec reserved-options field overflow",
        "expected_bug": True,
        "intra_object_ground_truth": True,
        "source": "harnesses/cve_2023_26076_shannon_sm_pco_derived_overflow.c",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2023-26076",
        ],
        "tags": ["firmware-derived", "heap", "memcpy", "baseband"],
        "fields": [
            {
                "object_type": "struct nrsm_pco_codec",
                "field_name": "reserved_options",
                "object_size": 40,
                "field_offset": 8,
                "field_size": 24,
                "kind": 3,
                "confidence": 100,
            }
        ],
        "notes": "CVE-derived userland harness from public Samsung/Shannon advisory shape.",
    },
    {
        "id": "cve_2023_26076_shannon_sm_pco_derived_no_bug",
        "cve_id": "CVE-2023-26076",
        "mode": "negative_control",
        "project": "samsung/shannon-baseband",
        "title": "Negative control for the Shannon SM PCO derived layout",
        "expected_bug": False,
        "intra_object_ground_truth": True,
        "source": "harnesses/cve_2023_26076_shannon_sm_pco_derived_no_bug.c",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2023-26076",
        ],
        "tags": ["firmware-derived", "heap", "memcpy", "negative"],
        "fields": [
            {
                "object_type": "struct nrsm_pco_codec",
                "field_name": "reserved_options",
                "object_size": 40,
                "field_offset": 8,
                "field_size": 24,
                "kind": 3,
                "confidence": 100,
            }
        ],
    },
    {
        "id": "cve_2023_26072_shannon_emergency_list_derived_overflow",
        "cve_id": "CVE-2023-26072",
        "mode": "derived_harness",
        "project": "samsung/shannon-baseband",
        "title": "Derived emergency-number-list heap field overflow",
        "expected_bug": True,
        "intra_object_ground_truth": True,
        "source": "harnesses/cve_2023_26072_shannon_emergency_list_derived_overflow.c",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2023-26072",
        ],
        "tags": ["firmware-derived", "heap", "memcpy", "baseband"],
        "fields": [
            {
                "object_type": "struct nrmm_emergency_list",
                "field_name": "numbers",
                "object_size": 72,
                "field_offset": 0,
                "field_size": 64,
                "kind": 3,
                "confidence": 100,
            }
        ],
    },
    {
        "id": "cve_2023_26072_shannon_emergency_list_derived_no_bug",
        "cve_id": "CVE-2023-26072",
        "mode": "negative_control",
        "project": "samsung/shannon-baseband",
        "title": "Negative control for the Shannon emergency-list derived layout",
        "expected_bug": False,
        "intra_object_ground_truth": True,
        "source": "harnesses/cve_2023_26072_shannon_emergency_list_derived_no_bug.c",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2023-26072",
        ],
        "tags": ["firmware-derived", "heap", "memcpy", "negative"],
        "fields": [
            {
                "object_type": "struct nrmm_emergency_list",
                "field_name": "numbers",
                "object_size": 72,
                "field_offset": 0,
                "field_size": 64,
                "kind": 3,
                "confidence": 100,
            }
        ],
    },
    {
        "id": "cve_2023_26073_shannon_extended_emergency_derived_overflow",
        "cve_id": "CVE-2023-26073",
        "mode": "derived_harness",
        "project": "samsung/shannon-baseband",
        "title": "Derived extended-emergency-number-list field overflow",
        "expected_bug": True,
        "intra_object_ground_truth": True,
        "source": "harnesses/cve_2023_26073_shannon_extended_emergency_derived_overflow.c",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2023-26073",
        ],
        "tags": ["firmware-derived", "heap", "memmove", "baseband"],
        "fields": [
            {
                "object_type": "struct nrmm_extended_emergency_list",
                "field_name": "entries",
                "object_size": 56,
                "field_offset": 0,
                "field_size": 48,
                "kind": 3,
                "confidence": 100,
            }
        ],
    },
    {
        "id": "cve_2023_26073_shannon_extended_emergency_derived_no_bug",
        "cve_id": "CVE-2023-26073",
        "mode": "negative_control",
        "project": "samsung/shannon-baseband",
        "title": "Negative control for the Shannon extended-emergency derived layout",
        "expected_bug": False,
        "intra_object_ground_truth": True,
        "source": "harnesses/cve_2023_26073_shannon_extended_emergency_derived_no_bug.c",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2023-26073",
        ],
        "tags": ["firmware-derived", "heap", "memmove", "negative"],
        "fields": [
            {
                "object_type": "struct nrmm_extended_emergency_list",
                "field_name": "entries",
                "object_size": 56,
                "field_offset": 0,
                "field_size": 48,
                "kind": 3,
                "confidence": 100,
            }
        ],
    },
    {
        "id": "cve_2023_26074_shannon_access_category_derived_overflow",
        "cve_id": "CVE-2023-26074",
        "mode": "derived_harness",
        "project": "samsung/shannon-baseband",
        "title": "Derived operator-defined access-category field overflow",
        "expected_bug": True,
        "intra_object_ground_truth": True,
        "source": "harnesses/cve_2023_26074_shannon_access_category_derived_overflow.c",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2023-26074",
        ],
        "tags": ["firmware-derived", "heap", "memset", "baseband"],
        "fields": [
            {
                "object_type": "struct nrmm_access_category",
                "field_name": "definitions",
                "object_size": 48,
                "field_offset": 0,
                "field_size": 40,
                "kind": 3,
                "confidence": 100,
            }
        ],
    },
    {
        "id": "cve_2023_26074_shannon_access_category_derived_no_bug",
        "cve_id": "CVE-2023-26074",
        "mode": "negative_control",
        "project": "samsung/shannon-baseband",
        "title": "Negative control for the Shannon access-category derived layout",
        "expected_bug": False,
        "intra_object_ground_truth": True,
        "source": "harnesses/cve_2023_26074_shannon_access_category_derived_no_bug.c",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2023-26074",
        ],
        "tags": ["firmware-derived", "heap", "memset", "negative"],
        "fields": [
            {
                "object_type": "struct nrmm_access_category",
                "field_name": "definitions",
                "object_size": 48,
                "field_offset": 0,
                "field_size": 40,
                "kind": 3,
                "confidence": 100,
            }
        ],
    },
    {
        "id": "cve_2023_49287_tinydir_derived_overflow",
        "cve_id": "CVE-2023-49287",
        "mode": "derived_harness",
        "project": "cxong/tinydir",
        "title": "Derived tinydir_file_open path field overflow",
        "expected_bug": True,
        "intra_object_ground_truth": True,
        "source": "harnesses/cve_2023_49287_tinydir_derived_overflow.c",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2023-49287",
            "https://github.com/cxong/tinydir/security/advisories/GHSA-jf5r-wgf4-qhxf",
        ],
        "tags": ["userland-derived", "heap", "strcpy"],
        "fields": [
            {
                "object_type": "struct tinydir_file",
                "field_name": "path",
                "object_size": 100,
                "field_offset": 0,
                "field_size": 64,
                "kind": 3,
                "confidence": 100,
            }
        ],
    },
    {
        "id": "cve_2023_49287_tinydir_derived_no_bug",
        "cve_id": "CVE-2023-49287",
        "mode": "negative_control",
        "project": "cxong/tinydir",
        "title": "Negative control for the TinyDir-derived layout",
        "expected_bug": False,
        "intra_object_ground_truth": True,
        "source": "harnesses/cve_2023_49287_tinydir_derived_no_bug.c",
        "references": [
            "https://github.com/cxong/tinydir/security/advisories/GHSA-jf5r-wgf4-qhxf",
        ],
        "tags": ["userland-derived", "heap", "strcpy", "negative"],
        "fields": [
            {
                "object_type": "struct tinydir_file",
                "field_name": "path",
                "object_size": 100,
                "field_offset": 0,
                "field_size": 64,
                "kind": 3,
                "confidence": 100,
            }
        ],
    },
    {
        "id": "cve_2015_1359_pdfium_derived_overflow",
        "cve_id": "CVE-2015-1359",
        "mode": "derived_harness",
        "project": "chromium/pdfium",
        "title": "Derived PDFium glyph-name off-by-one field overflow",
        "expected_bug": True,
        "intra_object_ground_truth": True,
        "source": "harnesses/cve_2015_1359_pdfium_derived_overflow.c",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2015-1359",
        ],
        "tags": ["userland-derived", "heap", "strcpy", "off-by-one"],
        "fields": [
            {
                "object_type": "struct pdfium_font_map",
                "field_name": "glyph_name",
                "object_size": 44,
                "field_offset": 0,
                "field_size": 32,
                "kind": 3,
                "confidence": 100,
            }
        ],
    },
    {
        "id": "cve_2015_1359_pdfium_derived_no_bug",
        "cve_id": "CVE-2015-1359",
        "mode": "negative_control",
        "project": "chromium/pdfium",
        "title": "Negative control for the PDFium-derived layout",
        "expected_bug": False,
        "intra_object_ground_truth": True,
        "source": "harnesses/cve_2015_1359_pdfium_derived_no_bug.c",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2015-1359",
        ],
        "tags": ["userland-derived", "heap", "strcpy", "negative"],
        "fields": [
            {
                "object_type": "struct pdfium_font_map",
                "field_name": "glyph_name",
                "object_size": 44,
                "field_offset": 0,
                "field_size": 32,
                "kind": 3,
                "confidence": 100,
            }
        ],
    },
    {
        "id": "cve_2022_3602_openssl_punycode_derived_overflow",
        "cve_id": "CVE-2022-3602",
        "mode": "derived_harness",
        "project": "openssl/openssl",
        "title": "Derived OpenSSL punycode four-byte field overflow",
        "expected_bug": True,
        "intra_object_ground_truth": True,
        "source": "harnesses/cve_2022_3602_openssl_punycode_derived_overflow.c",
        "references": [
            "https://www.openssl.org/news/secadv/20221101.txt",
            "https://nvd.nist.gov/vuln/detail/CVE-2022-3602",
        ],
        "tags": ["userland-derived", "heap", "memcpy", "four-byte-overflow"],
        "fields": [
            {
                "object_type": "struct openssl_punycode_frame",
                "field_name": "decoded",
                "object_size": 72,
                "field_offset": 0,
                "field_size": 64,
                "kind": 3,
                "confidence": 100,
            }
        ],
    },
    {
        "id": "cve_2022_3602_openssl_punycode_derived_no_bug",
        "cve_id": "CVE-2022-3602",
        "mode": "negative_control",
        "project": "openssl/openssl",
        "title": "Negative control for the OpenSSL CVE-2022-3602 derived layout",
        "expected_bug": False,
        "intra_object_ground_truth": True,
        "source": "harnesses/cve_2022_3602_openssl_punycode_derived_no_bug.c",
        "references": [
            "https://www.openssl.org/news/secadv/20221101.txt",
        ],
        "tags": ["userland-derived", "heap", "memcpy", "negative"],
        "fields": [
            {
                "object_type": "struct openssl_punycode_frame",
                "field_name": "decoded",
                "object_size": 72,
                "field_offset": 0,
                "field_size": 64,
                "kind": 3,
                "confidence": 100,
            }
        ],
    },
    {
        "id": "cve_2022_3786_openssl_punycode_derived_overflow",
        "cve_id": "CVE-2022-3786",
        "mode": "derived_harness",
        "project": "openssl/openssl",
        "title": "Derived OpenSSL punycode variable-length field overflow",
        "expected_bug": True,
        "intra_object_ground_truth": True,
        "source": "harnesses/cve_2022_3786_openssl_punycode_derived_overflow.c",
        "references": [
            "https://www.openssl.org/news/secadv/20221101.txt",
            "https://nvd.nist.gov/vuln/detail/CVE-2022-3786",
        ],
        "tags": ["userland-derived", "heap", "memset", "variable-length-overflow"],
        "fields": [
            {
                "object_type": "struct openssl_name_constraint_frame",
                "field_name": "decoded",
                "object_size": 92,
                "field_offset": 0,
                "field_size": 64,
                "kind": 3,
                "confidence": 100,
            }
        ],
    },
    {
        "id": "cve_2022_3786_openssl_punycode_derived_no_bug",
        "cve_id": "CVE-2022-3786",
        "mode": "negative_control",
        "project": "openssl/openssl",
        "title": "Negative control for the OpenSSL CVE-2022-3786 derived layout",
        "expected_bug": False,
        "intra_object_ground_truth": True,
        "source": "harnesses/cve_2022_3786_openssl_punycode_derived_no_bug.c",
        "references": [
            "https://www.openssl.org/news/secadv/20221101.txt",
        ],
        "tags": ["userland-derived", "heap", "memset", "negative"],
        "fields": [
            {
                "object_type": "struct openssl_name_constraint_frame",
                "field_name": "decoded",
                "object_size": 92,
                "field_offset": 0,
                "field_size": 64,
                "kind": 3,
                "confidence": 100,
            }
        ],
    },
]


HARNESS_SOURCES: dict[str, str] = {
    "cve_2022_3628_brcmfmac_derived_overflow.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef void (*reset_fn_t)(void *);

struct brcmf_usb_devinfo {
    char eventbuf[64];
    reset_fn_t bus_reset_func;
    void *bus_reset_ctx;
};

static volatile uintptr_t g_sink;

__attribute__((noinline))
static void parse_usb_event(struct brcmf_usb_devinfo *dev, const char *msg, size_t len) {
    memcpy(dev->eventbuf, msg, len);
}

int main(void) {
    struct brcmf_usb_devinfo *dev = malloc(sizeof(*dev));
    if (dev == NULL) {
        abort();
    }
    char packet[72];
    memset(packet, 'A', sizeof(packet));
    dev->bus_reset_func = (reset_fn_t)0x4141414142424242ULL;
    dev->bus_reset_ctx = dev;
    parse_usb_event(dev, packet, sizeof(packet));
    g_sink ^= (uintptr_t)dev->bus_reset_func;
    free(dev);
    return 0;
}
""",
}


HARNESS_SOURCES.update(
    {
        "cve_2023_26076_shannon_sm_pco_derived_overflow.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct nrsm_pco_codec {
    uint32_t session_id;
    uint32_t qos_flow_id;
    char reserved_options[24];
    uint32_t policy_flags;
    uint32_t next_state;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void decode_pco_options(struct nrsm_pco_codec *msg, const char *input, size_t len) {
    memcpy(msg->reserved_options, input, len);
}

int main(void) {
    struct nrsm_pco_codec *msg = malloc(sizeof(*msg));
    if (msg == NULL) {
        abort();
    }
    char input[32];
    memset(input, 'P', sizeof(input));
    msg->policy_flags = 0x12340000U;
    msg->next_state = 0x56780000U;
    decode_pco_options(msg, input, sizeof(input));
    g_sink ^= msg->policy_flags ^ msg->next_state;
    free(msg);
    return 0;
}
""",
        "cve_2023_26076_shannon_sm_pco_derived_no_bug.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct nrsm_pco_codec {
    uint32_t session_id;
    uint32_t qos_flow_id;
    char reserved_options[24];
    uint32_t policy_flags;
    uint32_t next_state;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void decode_pco_options(struct nrsm_pco_codec *msg, const char *input, size_t len) {
    memcpy(msg->reserved_options, input, len);
}

int main(void) {
    struct nrsm_pco_codec *msg = malloc(sizeof(*msg));
    if (msg == NULL) {
        abort();
    }
    char input[24];
    memset(input, 'Q', sizeof(input));
    msg->policy_flags = 0x01020304U;
    msg->next_state = 0x05060708U;
    decode_pco_options(msg, input, sizeof(input));
    g_sink ^= msg->policy_flags ^ msg->next_state;
    free(msg);
    return 0;
}
""",
        "cve_2023_26072_shannon_emergency_list_derived_overflow.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct nrmm_emergency_list {
    char numbers[64];
    uint32_t number_count;
    uint32_t parser_state;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void decode_emergency_numbers(struct nrmm_emergency_list *list, const char *input, size_t len) {
    memcpy(list->numbers, input, len);
}

int main(void) {
    struct nrmm_emergency_list *list = malloc(sizeof(*list));
    if (list == NULL) {
        abort();
    }
    char input[70];
    memset(input, '9', sizeof(input));
    list->number_count = 3;
    list->parser_state = 0x41424344U;
    decode_emergency_numbers(list, input, sizeof(input));
    g_sink ^= list->number_count ^ list->parser_state;
    free(list);
    return 0;
}
""",
        "cve_2023_26072_shannon_emergency_list_derived_no_bug.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct nrmm_emergency_list {
    char numbers[64];
    uint32_t number_count;
    uint32_t parser_state;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void decode_emergency_numbers(struct nrmm_emergency_list *list, const char *input, size_t len) {
    memcpy(list->numbers, input, len);
}

int main(void) {
    struct nrmm_emergency_list *list = malloc(sizeof(*list));
    if (list == NULL) {
        abort();
    }
    char input[64];
    memset(input, '1', sizeof(input));
    list->number_count = 2;
    list->parser_state = 0x10203040U;
    decode_emergency_numbers(list, input, sizeof(input));
    g_sink ^= list->number_count ^ list->parser_state;
    free(list);
    return 0;
}
""",
        "cve_2023_26073_shannon_extended_emergency_derived_overflow.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct nrmm_extended_emergency_list {
    char entries[48];
    uint32_t entry_count;
    uint32_t decode_state;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void decode_extended_entries(struct nrmm_extended_emergency_list *list, const char *input, size_t len) {
    memmove(list->entries, input, len);
}

int main(void) {
    struct nrmm_extended_emergency_list *list = malloc(sizeof(*list));
    if (list == NULL) {
        abort();
    }
    char input[56];
    memset(input, 'E', sizeof(input));
    list->entry_count = 4;
    list->decode_state = 0x99887766U;
    decode_extended_entries(list, input, sizeof(input));
    g_sink ^= list->entry_count ^ list->decode_state;
    free(list);
    return 0;
}
""",
        "cve_2023_26073_shannon_extended_emergency_derived_no_bug.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct nrmm_extended_emergency_list {
    char entries[48];
    uint32_t entry_count;
    uint32_t decode_state;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void decode_extended_entries(struct nrmm_extended_emergency_list *list, const char *input, size_t len) {
    memmove(list->entries, input, len);
}

int main(void) {
    struct nrmm_extended_emergency_list *list = malloc(sizeof(*list));
    if (list == NULL) {
        abort();
    }
    char input[48];
    memset(input, 'e', sizeof(input));
    list->entry_count = 1;
    list->decode_state = 0x01010101U;
    decode_extended_entries(list, input, sizeof(input));
    g_sink ^= list->entry_count ^ list->decode_state;
    free(list);
    return 0;
}
""",
        "cve_2023_26074_shannon_access_category_derived_overflow.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct nrmm_access_category {
    char definitions[40];
    uint32_t qos_policy;
    uint32_t category_mask;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void clear_access_categories(struct nrmm_access_category *category, size_t len) {
    memset(category->definitions, 0, len);
}

int main(void) {
    struct nrmm_access_category *category = malloc(sizeof(*category));
    if (category == NULL) {
        abort();
    }
    category->qos_policy = 0xAABBCCDDU;
    category->category_mask = 0x11223344U;
    clear_access_categories(category, 48);
    g_sink ^= category->qos_policy ^ category->category_mask;
    free(category);
    return 0;
}
""",
        "cve_2023_26074_shannon_access_category_derived_no_bug.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct nrmm_access_category {
    char definitions[40];
    uint32_t qos_policy;
    uint32_t category_mask;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void clear_access_categories(struct nrmm_access_category *category, size_t len) {
    memset(category->definitions, 0, len);
}

int main(void) {
    struct nrmm_access_category *category = malloc(sizeof(*category));
    if (category == NULL) {
        abort();
    }
    category->qos_policy = 0x01020304U;
    category->category_mask = 0x05060708U;
    clear_access_categories(category, 40);
    g_sink ^= category->qos_policy ^ category->category_mask;
    free(category);
    return 0;
}
""",
        "cve_2023_49287_tinydir_derived_overflow.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct tinydir_file {
    char path[64];
    char name[32];
    uint32_t is_dir;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void tinydir_file_open_derived(struct tinydir_file *file, const char *path) {
    strcpy(file->path, path);
}

int main(void) {
    struct tinydir_file *file = malloc(sizeof(*file));
    if (file == NULL) {
        abort();
    }
    file->is_dir = 0;
    tinydir_file_open_derived(file, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    g_sink ^= file->is_dir;
    free(file);
    return 0;
}
""",
        "cve_2023_49287_tinydir_derived_no_bug.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct tinydir_file {
    char path[64];
    char name[32];
    uint32_t is_dir;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void tinydir_file_open_derived(struct tinydir_file *file, const char *path) {
    strcpy(file->path, path);
}

int main(void) {
    struct tinydir_file *file = malloc(sizeof(*file));
    if (file == NULL) {
        abort();
    }
    file->is_dir = 0;
    tinydir_file_open_derived(file, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    g_sink ^= file->is_dir;
    free(file);
    return 0;
}
""",
        "cve_2015_1359_pdfium_derived_overflow.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct pdfium_font_map {
    char glyph_name[32];
    unsigned char widths[8];
    uint32_t encoding_id;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void pdfium_copy_glyph_name(struct pdfium_font_map *font, const char *name) {
    strcpy(font->glyph_name, name);
}

int main(void) {
    struct pdfium_font_map *font = malloc(sizeof(*font));
    if (font == NULL) {
        abort();
    }
    font->encoding_id = 0xCAFEBABEU;
    pdfium_copy_glyph_name(font, "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB");
    g_sink ^= font->encoding_id;
    free(font);
    return 0;
}
""",
        "cve_2015_1359_pdfium_derived_no_bug.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct pdfium_font_map {
    char glyph_name[32];
    unsigned char widths[8];
    uint32_t encoding_id;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void pdfium_copy_glyph_name(struct pdfium_font_map *font, const char *name) {
    strcpy(font->glyph_name, name);
}

int main(void) {
    struct pdfium_font_map *font = malloc(sizeof(*font));
    if (font == NULL) {
        abort();
    }
    font->encoding_id = 0x13572468U;
    pdfium_copy_glyph_name(font, "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB");
    g_sink ^= font->encoding_id;
    free(font);
    return 0;
}
""",
        "cve_2022_3602_openssl_punycode_derived_overflow.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct openssl_punycode_frame {
    char decoded[64];
    uint32_t codepoint;
    uint32_t name_type;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void ossl_punycode_decode_derived(struct openssl_punycode_frame *frame, const char *input, size_t len) {
    memcpy(frame->decoded, input, len);
}

int main(void) {
    struct openssl_punycode_frame *frame = malloc(sizeof(*frame));
    if (frame == NULL) {
        abort();
    }
    char input[68];
    memset(input, 'X', sizeof(input));
    frame->codepoint = 0xABCD1234U;
    frame->name_type = 0x00000002U;
    ossl_punycode_decode_derived(frame, input, sizeof(input));
    g_sink ^= frame->codepoint ^ frame->name_type;
    free(frame);
    return 0;
}
""",
        "cve_2022_3602_openssl_punycode_derived_no_bug.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct openssl_punycode_frame {
    char decoded[64];
    uint32_t codepoint;
    uint32_t name_type;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void ossl_punycode_decode_derived(struct openssl_punycode_frame *frame, const char *input, size_t len) {
    memcpy(frame->decoded, input, len);
}

int main(void) {
    struct openssl_punycode_frame *frame = malloc(sizeof(*frame));
    if (frame == NULL) {
        abort();
    }
    char input[64];
    memset(input, 'x', sizeof(input));
    frame->codepoint = 0x12345678U;
    frame->name_type = 0x00000001U;
    ossl_punycode_decode_derived(frame, input, sizeof(input));
    g_sink ^= frame->codepoint ^ frame->name_type;
    free(frame);
    return 0;
}
""",
        "cve_2022_3786_openssl_punycode_derived_overflow.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct openssl_name_constraint_frame {
    char decoded[64];
    char suffix[24];
    uint32_t flags;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void ossl_name_constraint_decode_derived(struct openssl_name_constraint_frame *frame, size_t len) {
    memset(frame->decoded, '.', len);
}

int main(void) {
    struct openssl_name_constraint_frame *frame = malloc(sizeof(*frame));
    if (frame == NULL) {
        abort();
    }
    frame->flags = 0xDEADBEEFU;
    ossl_name_constraint_decode_derived(frame, 80);
    g_sink ^= frame->flags;
    free(frame);
    return 0;
}
""",
        "cve_2022_3786_openssl_punycode_derived_no_bug.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct openssl_name_constraint_frame {
    char decoded[64];
    char suffix[24];
    uint32_t flags;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void ossl_name_constraint_decode_derived(struct openssl_name_constraint_frame *frame, size_t len) {
    memset(frame->decoded, '.', len);
}

int main(void) {
    struct openssl_name_constraint_frame *frame = malloc(sizeof(*frame));
    if (frame == NULL) {
        abort();
    }
    frame->flags = 0x01010101U;
    ossl_name_constraint_decode_derived(frame, 64);
    g_sink ^= frame->flags;
    free(frame);
    return 0;
}
""",
    }
)


HARNESS_SOURCES.update(
    {
        "cve_2022_3628_brcmfmac_derived_no_bug.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef void (*reset_fn_t)(void *);

struct brcmf_usb_devinfo {
    char eventbuf[64];
    reset_fn_t bus_reset_func;
    void *bus_reset_ctx;
};

static volatile uintptr_t g_sink;

__attribute__((noinline))
static void parse_usb_event(struct brcmf_usb_devinfo *dev, const char *msg, size_t len) {
    memcpy(dev->eventbuf, msg, len);
}

int main(void) {
    struct brcmf_usb_devinfo *dev = malloc(sizeof(*dev));
    if (dev == NULL) {
        abort();
    }
    char packet[64];
    memset(packet, 'B', sizeof(packet));
    dev->bus_reset_func = (reset_fn_t)0x5151515152525252ULL;
    dev->bus_reset_ctx = dev;
    parse_usb_event(dev, packet, sizeof(packet));
    g_sink ^= (uintptr_t)dev->bus_reset_func;
    free(dev);
    return 0;
}
""",
        "cve_2023_26075_shannon_msgcodec_derived_overflow.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct nrmm_msg_codec {
    uint16_t msg_type;
    uint16_t flags;
    uint32_t decoded_len;
    char service_area_list[32];
    uint32_t security_context;
    uint32_t next_state;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void decode_service_area(struct nrmm_msg_codec *msg, const char *input, size_t len) {
    memmove(msg->service_area_list, input, len);
}

int main(void) {
    struct nrmm_msg_codec *msg = malloc(sizeof(*msg));
    if (msg == NULL) {
        abort();
    }
    char input[40];
    memset(input, 'S', sizeof(input));
    msg->security_context = 0x11223344U;
    msg->next_state = 0x55667788U;
    decode_service_area(msg, input, sizeof(input));
    g_sink ^= msg->security_context ^ msg->next_state;
    free(msg);
    return 0;
}
""",
        "cve_2023_26075_shannon_msgcodec_derived_no_bug.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct nrmm_msg_codec {
    uint16_t msg_type;
    uint16_t flags;
    uint32_t decoded_len;
    char service_area_list[32];
    uint32_t security_context;
    uint32_t next_state;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void decode_service_area(struct nrmm_msg_codec *msg, const char *input, size_t len) {
    memmove(msg->service_area_list, input, len);
}

int main(void) {
    struct nrmm_msg_codec *msg = malloc(sizeof(*msg));
    if (msg == NULL) {
        abort();
    }
    char input[32];
    memset(input, 'T', sizeof(input));
    msg->security_context = 0x10203040U;
    msg->next_state = 0x50607080U;
    decode_service_area(msg, input, sizeof(input));
    g_sink ^= msg->security_context ^ msg->next_state;
    free(msg);
    return 0;
}
""",
    }
)

_IGNORED_LEGACY_HARNESS_TAIL = r'''

int main(void) {
    struct brcmf_usb_devinfo *dev = malloc(sizeof(*dev));
    if (dev == NULL) {
        abort();
    }
    char packet[72];
    memset(packet, 'A', sizeof(packet));
    dev->bus_reset_func = (reset_fn_t)0x4141414142424242ULL;
    dev->bus_reset_ctx = dev;
    parse_usb_event(dev, packet, sizeof(packet));
    g_sink ^= (uintptr_t)dev->bus_reset_func;
    free(dev);
    return 0;
}
""",
    "cve_2022_3628_brcmfmac_derived_no_bug.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef void (*reset_fn_t)(void *);

struct brcmf_usb_devinfo {
    char eventbuf[64];
    reset_fn_t bus_reset_func;
    void *bus_reset_ctx;
};

static volatile uintptr_t g_sink;

__attribute__((noinline))
static void parse_usb_event(struct brcmf_usb_devinfo *dev, const char *msg, size_t len) {
    memcpy(dev->eventbuf, msg, len);
}

int main(void) {
    struct brcmf_usb_devinfo *dev = malloc(sizeof(*dev));
    if (dev == NULL) {
        abort();
    }
    char packet[64];
    memset(packet, 'B', sizeof(packet));
    dev->bus_reset_func = (reset_fn_t)0x5151515152525252ULL;
    dev->bus_reset_ctx = dev;
    parse_usb_event(dev, packet, sizeof(packet));
    g_sink ^= (uintptr_t)dev->bus_reset_func;
    free(dev);
    return 0;
}
""",
    "cve_2023_26075_shannon_msgcodec_derived_overflow.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct nrmm_msg_codec {
    uint16_t msg_type;
    uint16_t flags;
    uint32_t decoded_len;
    char service_area_list[32];
    uint32_t security_context;
    uint32_t next_state;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void decode_service_area(struct nrmm_msg_codec *msg, const char *input, size_t len) {
    memmove(msg->service_area_list, input, len);
}

int main(void) {
    struct nrmm_msg_codec *msg = malloc(sizeof(*msg));
    if (msg == NULL) {
        abort();
    }
    char input[40];
    memset(input, 'S', sizeof(input));
    msg->security_context = 0x11223344U;
    msg->next_state = 0x55667788U;
    decode_service_area(msg, input, sizeof(input));
    g_sink ^= msg->security_context ^ msg->next_state;
    free(msg);
    return 0;
}
""",
    "cve_2023_26075_shannon_msgcodec_derived_no_bug.c": r"""#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct nrmm_msg_codec {
    uint16_t msg_type;
    uint16_t flags;
    uint32_t decoded_len;
    char service_area_list[32];
    uint32_t security_context;
    uint32_t next_state;
};

static volatile uint32_t g_sink;

__attribute__((noinline))
static void decode_service_area(struct nrmm_msg_codec *msg, const char *input, size_t len) {
    memmove(msg->service_area_list, input, len);
}

int main(void) {
    struct nrmm_msg_codec *msg = malloc(sizeof(*msg));
    if (msg == NULL) {
        abort();
    }
    char input[32];
    memset(input, 'T', sizeof(input));
    msg->security_context = 0x10203040U;
    msg->next_state = 0x50607080U;
    decode_service_area(msg, input, sizeof(input));
    g_sink ^= msg->security_context ^ msg->next_state;
    free(msg);
    return 0;
}
""",
}
'''


def _safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "__", value).strip("_")


def _run(
    cmd: list[str],
    *,
    timeout: int,
    env: dict[str, str] | None = None,
    stdin: str | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        input=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
        env=env,
    )


def _load_json_or_yaml(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(text)
    except ModuleNotFoundError as exc:
        raise ValueError(f"{path} is not JSON; install PyYAML to read YAML manifests") from exc
    if not isinstance(loaded, dict):
        raise ValueError(f"{path} must contain a mapping")
    return loaded


def load_cve_manifest(path: str | Path) -> tuple[Path, dict[str, Any], list[CVECase]]:
    manifest_path = Path(path).resolve()
    manifest = _load_json_or_yaml(manifest_path)
    cases: list[CVECase] = []
    for raw in manifest.get("cases", []):
        if not isinstance(raw, dict):
            raise ValueError("manifest cases must be mappings")
        if not raw.get("source") and not raw.get("binary"):
            raise ValueError(f"CVE case {raw.get('id', '<unknown>')} needs source or binary")
        cases.append(
            CVECase(
                id=str(raw["id"]),
                cve_id=str(raw.get("cve_id", "")),
                mode=str(raw.get("mode", "derived_harness")),
                project=str(raw.get("project", "")),
                title=str(raw.get("title", "")),
                vulnerable_version=raw.get("vulnerable_version"),
                fixed_version=raw.get("fixed_version"),
                expected_bug=bool(raw.get("expected_bug", False)),
                intra_object_ground_truth=bool(raw.get("intra_object_ground_truth", False)),
                source=raw.get("source"),
                binary=raw.get("binary"),
                references=[str(item) for item in raw.get("references", [])],
                tags=[str(item) for item in raw.get("tags", [])],
                run_args=[str(item) for item in raw.get("run_args", [])],
                stdin=raw.get("stdin"),
                env={str(k): str(v) for k, v in dict(raw.get("env", {})).items()},
                fields=[dict(item) for item in raw.get("fields", [])],
                notes=str(raw.get("notes", "")),
            )
        )
    return manifest_path.parent, manifest, cases


def write_seed_cve_corpus(out_dir: str | Path) -> dict[str, Any]:
    output = Path(out_dir)
    harness_dir = output / "harnesses"
    harness_dir.mkdir(parents=True, exist_ok=True)
    for filename, text in HARNESS_SOURCES.items():
        (harness_dir / filename).write_text(text, encoding="utf-8")
    manifest = {
        "name": "boasan-cve-seed-corpus",
        "description": (
            "Starter corpus for real-CVE evaluation. Current entries are CVE-derived "
            "userland harnesses with explicit intra-object ground truth; exact repro "
            "cases can be added with binary/source/run_args entries."
        ),
        "schema_version": 1,
        "cases": SEED_CVE_CASES,
    }
    # JSON is valid YAML, so this remains dependency-free while keeping the
    # conventional manifest.yaml path.
    (output / "manifest.yaml").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (output / "README.md").write_text(render_seed_readme(manifest), encoding="utf-8")
    return manifest


def render_seed_readme(manifest: dict[str, Any]) -> str:
    lines = [
        "# BOASan CVE Corpus",
        "",
        "This directory is a starter corpus for real-CVE evaluation.",
        "The bundled cases are CVE-derived userland harnesses, not exact vulnerable product replays.",
        "Use `mode: exact_repro` for future cases that include the original vulnerable version and trigger input.",
        "",
        "## Cases",
        "",
    ]
    for case in manifest.get("cases", []):
        expected = "bug" if case.get("expected_bug") else "negative"
        lines.append(f"- `{case['id']}` `{case['cve_id']}` `{case.get('mode')}` {expected}: {case.get('title', '')}")
    lines.append("")
    return "\n".join(lines)


def _compile_source(
    source: Path,
    output: Path,
    *,
    cc: str,
    timeout: int,
    asan: bool = False,
    extra_sources: list[Path] | None = None,
) -> tuple[bool, list[str], str]:
    output.parent.mkdir(parents=True, exist_ok=True)
    flags = [
        "-O0",
        "-g",
        "-w",
        "-fno-pie",
        "-no-pie",
        "-fno-omit-frame-pointer",
        "-fno-stack-protector",
        "-fno-builtin-memcpy",
        "-fno-builtin-memmove",
        "-fno-builtin-memset",
        "-fno-builtin-strcpy",
        "-fno-builtin-strncpy",
        "-U_FORTIFY_SOURCE",
        "-D_FORTIFY_SOURCE=0",
    ]
    if asan:
        flags.append("-fsanitize=address")
    sources = [source] + list(extra_sources or [])
    cmd = [cc, *flags, "-I", str(RUNTIME_DIR), *[str(item) for item in sources], "-pthread", "-ldl", "-o", str(output)]
    try:
        completed = _run(cmd, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        output_text = (exc.stdout or "") + (exc.stderr or "")
        return False, cmd, output_text
    return completed.returncode == 0, cmd, completed.stdout


def _build_preload_runtime(out_dir: Path, *, cc: str, timeout: int) -> tuple[bool, Path, list[str], str]:
    library = out_dir / "libboasan_rt_preload.so"
    cmd = [
        cc,
        "-O2",
        "-g",
        "-fPIC",
        "-shared",
        "-pthread",
        "-I",
        str(RUNTIME_DIR),
        str(RUNTIME_DIR / "boasan_rt.c"),
        "-ldl",
        "-o",
        str(library),
    ]
    try:
        completed = _run(cmd, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        output_text = (exc.stdout or "") + (exc.stderr or "")
        return False, library, cmd, output_text
    return completed.returncode == 0, library, cmd, completed.stdout


def _write_preload_metadata(case: CVECase, path: Path) -> bool:
    if not case.fields:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = ["# object_size field_offset field_size kind confidence\n"]
    for field_info in case.fields:
        try:
            object_size = int(field_info["object_size"])
            field_offset = int(field_info["field_offset"])
            field_size = int(field_info["field_size"])
        except (KeyError, TypeError, ValueError):
            continue
        kind = int(field_info.get("kind", 3))
        confidence = int(field_info.get("confidence", 100))
        lines.append(f"{object_size} {field_offset} {field_size} {kind} {confidence}\n")
    if len(lines) == 1:
        return False
    path.write_text("".join(lines), encoding="utf-8")
    return True


def _run_binary(
    binary: Path,
    case: CVECase,
    *,
    timeout: int,
    marker: str,
    env: dict[str, str] | None = None,
) -> tuple[str, int | None, str, bool]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    if case.env:
        merged_env.update(case.env)
    cmd = [str(binary), *case.run_args]
    try:
        completed = _run(cmd, timeout=timeout, env=merged_env, stdin=case.stdin)
    except subprocess.TimeoutExpired as exc:
        output_text = (exc.stdout or "") + (exc.stderr or "")
        return "timeout", None, output_text, marker in output_text
    reported = marker in completed.stdout
    if reported:
        return "reported", completed.returncode, completed.stdout, True
    if completed.returncode == 0:
        return "clean", completed.returncode, completed.stdout, False
    return "failed_without_report", completed.returncode, completed.stdout, False


def _analyze_binary(binary: Path, analysis_dir: Path, *, timeout: int, compact: bool) -> tuple[bool, dict[str, Any], str]:
    cmd = [sys.executable, "-m", "boasan.cli", "analyze", str(binary), "--out", str(analysis_dir)]
    if compact:
        cmd.append("--compact")
    cmd.extend(
        [
            "--max-disasm-instructions",
            "50000",
            "--max-text-bytes",
            "2000000",
            "--max-cfg-nodes",
            "1",
            "--max-access-objects",
            "256",
        ]
    )
    try:
        completed = _run(cmd, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        output_text = (exc.stdout or "") + (exc.stderr or "")
        return False, {}, output_text
    if completed.returncode != 0:
        return False, {}, completed.stdout
    report_path = analysis_dir / "report.json"
    if not report_path.exists():
        return False, {}, completed.stdout + "\nmissing report.json"
    return True, read_json(report_path), completed.stdout


def _result_from_report(
    case: CVECase,
    status: str,
    binary: Path | None,
    analysis_dir: Path,
    report: dict[str, Any] | None,
    analyze_log: str,
    compile_log: str,
) -> CVECaseResult:
    report = report or {}
    return CVECaseResult(
        id=case.id,
        cve_id=case.cve_id,
        mode=case.mode,
        project=case.project,
        expected_bug=case.expected_bug,
        status=status,
        binary=str(binary) if binary is not None else None,
        analysis_dir=str(analysis_dir),
        compile_log=compile_log[-12000:],
        analyze_log=analyze_log[-12000:],
        function_count=int(report.get("function_count", 0) or 0),
        object_count=int(report.get("recovered_object_count", 0) or 0),
        field_count=int(report.get("recovered_field_count", 0) or 0),
        high_confidence_array_field_count=int(report.get("high_confidence_array_field_count", 0) or 0),
        instrumentation_point_count=int(report.get("instrumentation_point_count", 0) or 0),
        fatal_check_count=int(report.get("fatal_check_count", 0) or 0),
    )


def _source_oracle(
    case: CVECase,
    source: Path,
    build_dir: Path,
    *,
    cc: str,
    compile_timeout: int,
    run_timeout: int,
) -> tuple[str, bool, int | None, str, int]:
    transformed, info = instrument_source_text(source.read_text(encoding="utf-8"), relative_path=str(source))
    transformed_path = build_dir / "source_oracle_src" / f"{case.id}.c"
    transformed_path.parent.mkdir(parents=True, exist_ok=True)
    transformed_path.write_text(transformed, encoding="utf-8")
    binary = build_dir / "source_oracle" / case.id
    ok, cmd, log = _compile_source(
        transformed_path,
        binary,
        cc=cc,
        timeout=compile_timeout,
        extra_sources=[RUNTIME_DIR / "boasan_rt.c"],
    )
    if not ok:
        return "compile_failed", False, None, f"$ {' '.join(cmd)}\n{log}", info.inserted_checks
    status, returncode, run_log, reported = _run_binary(binary, case, timeout=run_timeout, marker=BOASAN_REPORT)
    return status, reported, returncode, run_log, info.inserted_checks


def _metric_block(results: list[CVECaseResult], attr: str) -> dict[str, Any]:
    positives = [item for item in results if item.expected_bug]
    negatives = [item for item in results if not item.expected_bug]
    true_positive = sum(1 for item in positives if bool(getattr(item, attr)))
    false_negative = len(positives) - true_positive
    false_positive = sum(1 for item in negatives if bool(getattr(item, attr)))
    true_negative = len(negatives) - false_positive
    return {
        "positive_count": len(positives),
        "negative_count": len(negatives),
        "true_positive": true_positive,
        "false_negative": false_negative,
        "false_positive": false_positive,
        "true_negative": true_negative,
        "recall": true_positive / len(positives) if positives else None,
        "false_positive_rate": false_positive / len(negatives) if negatives else None,
    }


def summarize_cve_results(manifest: dict[str, Any], cases: list[CVECase], results: list[CVECaseResult]) -> dict[str, Any]:
    by_status: dict[str, int] = {}
    by_mode: dict[str, int] = {}
    by_cve: dict[str, int] = {}
    for case in cases:
        by_mode[case.mode] = by_mode.get(case.mode, 0) + 1
        by_cve[case.cve_id] = by_cve.get(case.cve_id, 0) + 1
    for result in results:
        by_status[result.status] = by_status.get(result.status, 0) + 1
    analyzed = [result for result in results if result.status == "analyzed"]
    return {
        "name": manifest.get("name", "boasan-cve-corpus"),
        "case_count": len(cases),
        "processed_count": len(results),
        "bug_count": sum(1 for case in cases if case.expected_bug),
        "negative_count": sum(1 for case in cases if not case.expected_bug),
        "analyzed_count": len(analyzed),
        "failed_count": sum(1 for result in results if result.status != "analyzed"),
        "cases_with_instrumentation": sum(1 for result in analyzed if result.instrumentation_point_count > 0),
        "cases_with_fatal_checks": sum(1 for result in analyzed if result.fatal_check_count > 0),
        "total_functions": sum(result.function_count for result in analyzed),
        "total_objects": sum(result.object_count for result in analyzed),
        "total_fields": sum(result.field_count for result in analyzed),
        "total_high_confidence_array_fields": sum(result.high_confidence_array_field_count for result in analyzed),
        "total_instrumentation_points": sum(result.instrumentation_point_count for result in analyzed),
        "total_fatal_checks": sum(result.fatal_check_count for result in analyzed),
        "asan": _metric_block([result for result in results if result.asan_status != "not_run"], "asan_reported"),
        "boasan_preload": _metric_block(
            [result for result in results if result.boasan_preload_status != "not_run"],
            "boasan_preload_reported",
        ),
        "source_oracle": _metric_block(
            [result for result in results if result.source_oracle_status != "not_run"],
            "source_oracle_reported",
        ),
        "by_status": dict(sorted(by_status.items())),
        "by_mode": dict(sorted(by_mode.items())),
        "by_cve": dict(sorted(by_cve.items())),
        "notes": [
            "derived_harness cases preserve public CVE layout/overflow shape but are not exact vulnerable product replays.",
            "exact_repro cases should include original source/binary, vulnerable version, and trigger inputs.",
        ],
    }


def render_cve_summary_md(summary: dict[str, Any], results: list[CVECaseResult]) -> str:
    lines = [
        "# BOASan CVE Corpus Batch",
        "",
        "## Summary",
        "",
        f"- Cases: `{summary['case_count']}`",
        f"- Processed: `{summary['processed_count']}`",
        f"- Analyzed: `{summary['analyzed_count']}`",
        f"- Failed: `{summary['failed_count']}`",
        f"- Bug cases: `{summary['bug_count']}`",
        f"- Negative controls: `{summary['negative_count']}`",
        f"- Cases with instrumentation: `{summary['cases_with_instrumentation']}`",
        f"- Cases with fatal checks: `{summary['cases_with_fatal_checks']}`",
        f"- Total instrumentation points: `{summary['total_instrumentation_points']}`",
        "",
        "## Runtime Metrics",
        "",
    ]
    for tool in ("asan", "boasan_preload", "source_oracle"):
        block = summary[tool]
        recall = block["recall"]
        fpr = block["false_positive_rate"]
        recall_text = "n/a" if recall is None else f"{recall:.3f}"
        fpr_text = "n/a" if fpr is None else f"{fpr:.3f}"
        lines.append(
            f"- `{tool}`: TP=`{block['true_positive']}` FN=`{block['false_negative']}` "
            f"FP=`{block['false_positive']}` TN=`{block['true_negative']}` "
            f"recall=`{recall_text}` FPR=`{fpr_text}`"
        )
    lines.extend(["", "## Cases", ""])
    for result in results:
        lines.append(
            f"- `{result.id}` `{result.cve_id}` status=`{result.status}` "
            f"points=`{result.instrumentation_point_count}` fatal=`{result.fatal_check_count}` "
            f"ASan=`{result.asan_status}` preload=`{result.boasan_preload_status}` "
            f"oracle=`{result.source_oracle_status}`"
        )
    lines.append("")
    return "\n".join(lines)


def _result_to_dict(result: CVECaseResult) -> dict[str, Any]:
    return result.__dict__.copy()


def run_cve_corpus_batch(
    manifest_path: str | Path,
    out_dir: str | Path,
    *,
    limit: int | None = None,
    cc: str = "cc",
    compile_timeout: int = 120,
    analyze_timeout: int = 180,
    run_timeout: int = 30,
    compact: bool = True,
    keep_build: bool = True,
) -> tuple[list[CVECase], list[CVECaseResult], dict[str, Any]]:
    manifest_dir, manifest, cases = load_cve_manifest(manifest_path)
    if limit is not None:
        cases = cases[:limit]
    output = Path(out_dir)
    build = output / "build"
    analysis_root = output / "analysis"
    output.mkdir(parents=True, exist_ok=True)
    build.mkdir(parents=True, exist_ok=True)
    analysis_root.mkdir(parents=True, exist_ok=True)

    runtime_ok, runtime_library, runtime_cmd, runtime_log = _build_preload_runtime(build, cc=cc, timeout=compile_timeout)
    if not runtime_ok:
        raise RuntimeError(f"failed to build BOASan preload runtime: {' '.join(runtime_cmd)}\n{runtime_log}")

    results: list[CVECaseResult] = []
    for index, case in enumerate(cases, start=1):
        print(f"[{index}/{len(cases)}] {case.id}", flush=True)
        compile_log = ""
        binary: Path | None = None
        source: Path | None = None
        if case.binary:
            binary = (manifest_dir / case.binary).resolve()
        elif case.source:
            source = (manifest_dir / case.source).resolve()
            binary = build / "normal" / case.id
            ok, cmd, log = _compile_source(source, binary, cc=cc, timeout=compile_timeout)
            compile_log += f"$ {' '.join(cmd)}\n{log}"
            if not ok:
                result = _result_from_report(case, "compile_failed", None, analysis_root / _safe_name(case.id), None, "", compile_log)
                results.append(result)
                continue

        if binary is None or not binary.exists():
            result = _result_from_report(case, "missing_binary", binary, analysis_root / _safe_name(case.id), None, "", compile_log)
            results.append(result)
            continue

        analysis_dir = analysis_root / _safe_name(case.id)
        ok, report, analyze_log = _analyze_binary(binary, analysis_dir, timeout=analyze_timeout, compact=False if case.fields else compact)
        result = _result_from_report(case, "analyzed" if ok else "analyze_failed", binary, analysis_dir, report if ok else None, analyze_log, compile_log)

        metadata_path = build / "preload_metadata" / f"{case.id}.meta"
        metadata_summary = build / "preload_metadata" / f"{case.id}.json"
        if ok:
            try:
                metadata_result = generate_preload_metadata(
                    analysis_dir,
                    metadata_path,
                    metadata_summary,
                    require_bulk_string_evidence=True,
                    include_layout_gaps=True,
                )
                result.boasan_preload_metadata = metadata_result.metadata_path
                result.boasan_preload_metadata_entries = metadata_result.entry_count
                if metadata_result.entry_count > 0:
                    result.boasan_preload_metadata_source = "binary_analysis"
            except Exception as exc:
                result.boasan_preload_log = str(exc)

        if result.boasan_preload_metadata_entries == 0 and _write_preload_metadata(case, metadata_path):
            result.boasan_preload_metadata = str(metadata_path)
            result.boasan_preload_metadata_source = "manifest_fields"
            try:
                result.boasan_preload_metadata_entries = max(0, len(metadata_path.read_text(encoding="utf-8").splitlines()) - 1)
            except OSError:
                result.boasan_preload_metadata_entries = 0

        if result.boasan_preload_metadata_entries > 0 and result.boasan_preload_metadata is not None:
            env = {
                "LD_PRELOAD": str(runtime_library),
                "BOASAN_PRELOAD_METADATA": result.boasan_preload_metadata,
                "BOASAN_OPTIONS": "halt_on_error=1",
            }
            status, returncode, log, reported = _run_binary(binary, case, timeout=run_timeout, marker=BOASAN_REPORT, env=env)
            result.boasan_preload_status = status
            result.boasan_preload_returncode = returncode
            result.boasan_preload_log = log[-12000:]
            result.boasan_preload_reported = reported

        if source is not None:
            asan_binary = build / "asan" / case.id
            ok, cmd, log = _compile_source(source, asan_binary, cc=cc, timeout=compile_timeout, asan=True)
            result.compile_log += f"\n$ {' '.join(cmd)}\n{log}"
            if ok:
                asan_env = {"ASAN_OPTIONS": "detect_leaks=0:halt_on_error=1:abort_on_error=1"}
                status, returncode, run_log, reported = _run_binary(
                    asan_binary,
                    case,
                    timeout=run_timeout,
                    marker=ASAN_REPORT,
                    env=asan_env,
                )
                result.asan_status = status
                result.asan_returncode = returncode
                result.asan_log = run_log[-12000:]
                result.asan_reported = reported
            else:
                result.asan_status = "compile_failed"
                result.asan_log = log[-12000:]

            status, reported, returncode, log, checks = _source_oracle(
                case,
                source,
                build,
                cc=cc,
                compile_timeout=compile_timeout,
                run_timeout=run_timeout,
            )
            result.source_oracle_status = status
            result.source_oracle_reported = reported
            result.source_oracle_returncode = returncode
            result.source_oracle_log = log[-12000:]
            result.source_oracle_checks = checks

        results.append(result)

    summary = summarize_cve_results(manifest, cases, results)
    write_json(output / "cve_summary.json", summary)
    write_json(output / "cve_results.json", [_result_to_dict(result) for result in results])
    with (output / "cve_results.jsonl").open("w", encoding="utf-8") as handle:
        for result in results:
            handle.write(json.dumps(_result_to_dict(result), sort_keys=True) + "\n")
    (output / "summary.md").write_text(render_cve_summary_md(summary, results), encoding="utf-8")
    if not keep_build:
        shutil.rmtree(build, ignore_errors=True)
    return cases, results, summary
