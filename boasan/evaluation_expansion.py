from __future__ import annotations

from pathlib import Path
from typing import Any

from .metadata import read_json, write_json


PROJECT_ROOT = Path(__file__).resolve().parents[1]


HARD_NEGATIVE_CASES: list[dict[str, str]] = [
    {
        "id": "flexible_array_member_safe",
        "feature": "flexible array member",
        "source": r'''#include <stdlib.h>
#include <string.h>

struct Packet {
    int len;
    char data[];
};

int main(void) {
    int n = 32;
    struct Packet *p = malloc(sizeof(*p) + (size_t)n);
    if (!p) return 1;
    p->len = n;
    memset(p->data, 'A', (size_t)n);
    free(p);
    return 0;
}
''',
    },
    {
        "id": "tail_padding_object_init_safe",
        "feature": "whole-object initialization and padding",
        "source": r'''#include <stdlib.h>
#include <string.h>

struct Padded {
    char tag;
    int value;
};

int main(void) {
    struct Padded *p = malloc(sizeof(*p));
    if (!p) return 1;
    memset(p, 0, sizeof(*p));
    p->tag = 1;
    p->value = 7;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "packed_struct_safe",
        "feature": "packed struct",
        "source": r'''#include <stdlib.h>

struct __attribute__((packed)) Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->header[15] = 'A';
    p->flag = 1;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "nested_struct_safe",
        "feature": "nested struct field",
        "source": r'''#include <stdlib.h>

struct Inner {
    char data[16];
};

struct Outer {
    int len;
    struct Inner inner;
    int checksum;
};

int main(void) {
    struct Outer *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->inner.data[15] = 'A';
    p->checksum = 3;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "union_overlay_safe",
        "feature": "union overlay",
        "source": r'''#include <stdlib.h>

union U {
    char bytes[16];
    int words[4];
};

int main(void) {
    union U *u = malloc(sizeof(*u));
    if (!u) return 1;
    u->bytes[15] = 'A';
    u->words[0] = 1;
    free(u);
    return 0;
}
''',
    },
    {
        "id": "array_of_struct_boundary_safe",
        "feature": "array-of-struct boundary-safe access",
        "source": r'''#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = calloc(4, sizeof(*p));
    if (!p) return 1;
    p[3].header[15] = 'A';
    p[3].flag = 9;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "scalar_neighbor_fixed_write_safe",
        "feature": "fixed scalar neighbor access",
        "source": r'''#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->header[0] = 'A';
    p->flag = 1;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "exact_memcpy_field_safe",
        "feature": "bulk copy exactly within field",
        "source": r'''#include <stdlib.h>
#include <string.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    char src[16];
    if (!p) return 1;
    memset(src, 'B', sizeof(src));
    memcpy(p->header, src, sizeof(src));
    free(p);
    return 0;
}
''',
    },
    {
        "id": "pointer_field_neighbor_safe",
        "feature": "pointer field next to array field",
        "source": r'''#include <stdlib.h>

struct Packet {
    char *name;
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->name = p->header;
    p->header[15] = 'A';
    p->flag = 1;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "aligned_struct_safe",
        "feature": "explicit alignment",
        "source": r'''#include <stdlib.h>

struct __attribute__((aligned(32))) Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = aligned_alloc(32, sizeof(*p));
    if (!p) return 1;
    p->header[15] = 'A';
    p->flag = 1;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "custom_allocator_safe",
        "feature": "custom allocator wrapper",
        "source": r'''#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

__attribute__((noinline))
static void *xalloc(size_t n) {
    return malloc(n);
}

int main(void) {
    struct Packet *p = xalloc(sizeof(*p));
    if (!p) return 1;
    p->header[15] = 'A';
    p->flag = 1;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "safe_strncpy_nul_padded",
        "feature": "string copy within field",
        "source": r'''#include <stdlib.h>
#include <string.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    strncpy(p->header, "short", sizeof(p->header));
    p->flag = 1;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "realloc_grow_flexible_array_safe",
        "feature": "realloc-grown flexible array member",
        "source": r'''#include <stdlib.h>
#include <string.h>

struct Packet {
    int len;
    char data[];
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p) + 8);
    if (!p) return 1;
    p->len = 8;
    p = realloc(p, sizeof(*p) + 32);
    if (!p) return 1;
    p->len = 32;
    memset(p->data, 'R', 32);
    free(p);
    return 0;
}
''',
    },
    {
        "id": "gnu_zero_length_array_safe",
        "feature": "GNU zero-length trailing array",
        "source": r'''#include <stdlib.h>
#include <string.h>

struct Packet {
    int len;
    char data[0];
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p) + 24);
    if (!p) return 1;
    p->len = 24;
    memset(p->data, 'Z', 24);
    free(p);
    return 0;
}
''',
    },
    {
        "id": "bitfield_neighbor_safe",
        "feature": "bitfield neighbor next to array",
        "source": r'''#include <stdlib.h>

struct Packet {
    unsigned flag:1;
    unsigned kind:7;
    char header[16];
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->flag = 1;
    p->kind = 3;
    p->header[15] = 'B';
    free(p);
    return 0;
}
''',
    },
    {
        "id": "anonymous_union_safe",
        "feature": "anonymous union with array member",
        "source": r'''#include <stdlib.h>

struct Packet {
    int tag;
    union {
        char bytes[16];
        unsigned words[4];
    };
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->tag = 1;
    p->bytes[15] = 'U';
    p->words[0] = 7;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "whole_object_copy_safe",
        "feature": "whole-object copy",
        "source": r'''#include <stdlib.h>
#include <string.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet src;
    struct Packet *dst = malloc(sizeof(*dst));
    if (!dst) return 1;
    memset(&src, 0, sizeof(src));
    src.header[0] = 'W';
    src.flag = 2;
    memcpy(dst, &src, sizeof(*dst));
    free(dst);
    return 0;
}
''',
    },
    {
        "id": "struct_assignment_safe",
        "feature": "compiler-generated struct assignment",
        "source": r'''#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet src = {{0}, 9};
    struct Packet *dst = malloc(sizeof(*dst));
    if (!dst) return 1;
    src.header[15] = 'S';
    *dst = src;
    free(dst);
    return 0;
}
''',
    },
    {
        "id": "memmove_overlap_within_field_safe",
        "feature": "overlapping memmove inside one field",
        "source": r'''#include <stdlib.h>
#include <string.h>

struct Packet {
    char header[32];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    memset(p->header, 'M', sizeof(p->header));
    memmove(p->header + 4, p->header, 16);
    p->flag = 1;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "snprintf_bounded_safe",
        "feature": "bounded snprintf within field",
        "source": r'''#include <stdio.h>
#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    snprintf(p->header, sizeof(p->header), "%s", "ok");
    p->flag = 1;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "wrapper_memcpy_exact_safe",
        "feature": "exact copy through wrapper",
        "source": r'''#include <stdlib.h>
#include <string.h>

struct Packet {
    char header[16];
    int flag;
};

__attribute__((noinline))
static void copy16(char *dst, const char *src) {
    memcpy(dst, src, 16);
}

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    char src[16];
    if (!p) return 1;
    memset(src, 'C', sizeof(src));
    copy16(p->header, src);
    p->flag = 1;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "volatile_index_bounded_safe",
        "feature": "bounded volatile index",
        "source": r'''#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    volatile int idx = 15;
    if (!p) return 1;
    p->header[idx] = 'V';
    p->flag = 1;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "two_arrays_independent_safe",
        "feature": "two adjacent arrays with in-field writes",
        "source": r'''#include <stdlib.h>

struct Packet {
    char header[16];
    char payload[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->header[15] = 'H';
    p->payload[15] = 'P';
    p->flag = 1;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "matrix_field_safe",
        "feature": "two-dimensional array field",
        "source": r'''#include <stdlib.h>

struct Packet {
    char matrix[4][8];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->matrix[3][7] = 'X';
    p->flag = 1;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "nested_array_of_struct_safe",
        "feature": "nested array-of-struct in-field write",
        "source": r'''#include <stdlib.h>

struct Cell {
    char data[8];
    int id;
};

struct Packet {
    struct Cell cells[4];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->cells[3].data[7] = 'N';
    p->cells[3].id = 3;
    p->flag = 1;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "designated_init_heap_copy_safe",
        "feature": "designated initializer copied to heap",
        "source": r'''#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet init = {.header = "init", .flag = 4};
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    *p = init;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "calloc_zero_init_safe",
        "feature": "calloc zero initialization",
        "source": r'''#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = calloc(1, sizeof(*p));
    if (!p) return 1;
    p->header[15] = '0';
    p->flag = 1;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "alloca_stack_buffer_safe",
        "feature": "alloca object with safe field write",
        "source": r'''#include <alloca.h>
#include <string.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = alloca(sizeof(*p));
    memset(p, 0, sizeof(*p));
    p->header[15] = 'A';
    p->flag = 1;
    return 0;
}
''',
    },
    {
        "id": "vla_stack_copy_safe",
        "feature": "VLA bounded copy",
        "source": r'''#include <string.h>

int main(void) {
    int n = 16;
    char dst[n];
    char src[16];
    memset(src, 'L', sizeof(src));
    memcpy(dst, src, sizeof(src));
    return dst[0] == 'L' ? 0 : 1;
}
''',
    },
    {
        "id": "pointer_arithmetic_in_field_safe",
        "feature": "pointer arithmetic inside field",
        "source": r'''#include <stdlib.h>
#include <string.h>

struct Packet {
    char header[32];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    char *q;
    if (!p) return 1;
    memset(p->header, 0, sizeof(p->header));
    q = p->header + 8;
    q[7] = 'Q';
    p->flag = 1;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "uint64_scalar_neighbor_safe",
        "feature": "64-bit scalar neighbor",
        "source": r'''#include <stdint.h>
#include <stdlib.h>

struct Packet {
    char header[16];
    uint64_t counter;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->header[15] = '8';
    p->counter = 0x1122334455667788ULL;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "short_field_exact_write_safe",
        "feature": "short array field exact boundary write",
        "source": r'''#include <stdlib.h>

struct Packet {
    char tag[4];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->tag[3] = 'T';
    p->flag = 1;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "suffix_array_safe",
        "feature": "array field after scalar prefix",
        "source": r'''#include <stdlib.h>

struct Packet {
    int len;
    char payload[16];
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->len = 16;
    p->payload[15] = 'P';
    free(p);
    return 0;
}
''',
    },
    {
        "id": "memcpy_second_array_exact_safe",
        "feature": "exact copy to second adjacent array",
        "source": r'''#include <stdlib.h>
#include <string.h>

struct Packet {
    char header[16];
    char payload[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    char src[16];
    if (!p) return 1;
    memset(src, 'Y', sizeof(src));
    memcpy(p->payload, src, sizeof(src));
    p->flag = 1;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "memcmp_within_field_safe",
        "feature": "read-only bounded comparison",
        "source": r'''#include <stdlib.h>
#include <string.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    char src[16];
    int ok;
    if (!p) return 1;
    memset(p->header, 'M', sizeof(p->header));
    memset(src, 'M', sizeof(src));
    ok = memcmp(p->header, src, sizeof(src));
    free(p);
    return ok == 0 ? 0 : 1;
}
''',
    },
    {
        "id": "nested_union_member_safe",
        "feature": "nested union member access",
        "source": r'''#include <stdlib.h>

struct Packet {
    int tag;
    union {
        struct {
            char name[16];
            int id;
        } named;
        char raw[20];
    } u;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    p->tag = 1;
    p->u.named.name[15] = 'K';
    p->u.named.id = 7;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "bounded_loop_with_sizeof_safe",
        "feature": "loop bounded by sizeof field",
        "source": r'''#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    size_t i;
    if (!p) return 1;
    for (i = 0; i < sizeof(p->header); i++) {
        p->header[i] = (char)i;
    }
    p->flag = 1;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "bounded_loop_with_runtime_len_safe",
        "feature": "loop bounded by runtime length below field size",
        "source": r'''#include <stdlib.h>

struct Packet {
    int len;
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    int i;
    if (!p) return 1;
    p->len = 12;
    for (i = 0; i < p->len; i++) {
        p->header[i] = 'R';
    }
    p->flag = 1;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "field_address_escape_no_write_safe",
        "feature": "field address escapes to read-only helper",
        "source": r'''#include <stdlib.h>

struct Packet {
    char header[16];
    int flag;
};

__attribute__((noinline))
static int first_byte(const char *p) {
    return p[0];
}

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    int value;
    if (!p) return 1;
    p->header[0] = 'E';
    value = first_byte(p->header);
    p->flag = value;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "safe_memset_partial_field",
        "feature": "partial memset inside field",
        "source": r'''#include <stdlib.h>
#include <string.h>

struct Packet {
    char header[32];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    if (!p) return 1;
    memset(p->header + 8, 0, 16);
    p->flag = 1;
    free(p);
    return 0;
}
''',
    },
    {
        "id": "safe_memcpy_offset_subfield",
        "feature": "offset copy within larger field",
        "source": r'''#include <stdlib.h>
#include <string.h>

struct Packet {
    char header[32];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(*p));
    char src[8];
    if (!p) return 1;
    memset(src, 'O', sizeof(src));
    memcpy(p->header + 16, src, sizeof(src));
    p->flag = 1;
    free(p);
    return 0;
}
''',
    },
]


def _load_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    data = read_json(path)
    return data if isinstance(data, dict) else {}


def _metric(value: Any, default: Any = 0) -> Any:
    return default if value is None else value


def write_hard_negative_suite(out_dir: str | Path) -> dict[str, Any]:
    output = Path(out_dir)
    source_dir = output / "src"
    source_dir.mkdir(parents=True, exist_ok=True)
    cases: list[dict[str, Any]] = []
    for case in HARD_NEGATIVE_CASES:
        source_path = source_dir / f"{case['id']}.c"
        source_path.write_text(case["source"], encoding="utf-8")
        cases.append(
            {
                "id": case["id"],
                "feature": case["feature"],
                "source": source_path.relative_to(output).as_posix(),
                "expected_bug": False,
                "expected_boasan_report": False,
                "purpose": "hard negative for legal C idioms that resemble intra-object accesses",
            }
        )
    manifest = {
        "name": "boasan-hard-negative-corner-cases",
        "description": "Benign corner cases used to stress BOASan's false-positive policy.",
        "case_count": len(cases),
        "cases": cases,
    }
    write_json(output / "manifest.json", manifest)
    (output / "README.md").write_text(render_hard_negative_readme(manifest), encoding="utf-8")
    return manifest


def render_hard_negative_readme(manifest: dict[str, Any]) -> str:
    lines = [
        "# BOASan Hard-Negative Corner Cases",
        "",
        "These cases are expected to run without BOASan reports. They exercise legal C idioms that resemble field-sensitive accesses.",
        "",
        "| Case | Feature | Expected |",
        "| --- | --- | --- |",
    ]
    for case in manifest.get("cases", []):
        lines.append(f"| `{case['id']}` | {case['feature']} | no report |")
    lines.extend(
        [
            "",
            "Suggested Linux run:",
            "",
            "```sh",
            "python3 -m boasan.cli hard-negative-suite --out datasets/hard_negative",
            "./scripts/run_hard_negative_suite.sh datasets/hard_negative out/hard-negative-v1",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def _sum_matrix_by_opt(matrix: dict[str, Any]) -> list[dict[str, Any]]:
    rows = matrix.get("rows", [])
    buckets: dict[tuple[str, str, str], dict[str, Any]] = {}
    for row in rows if isinstance(rows, list) else []:
        key = (str(row.get("dataset")), str(row.get("tool")), str(row.get("opt")))
        bucket = buckets.setdefault(
            key,
            {
                "dataset": key[0],
                "tool": key[1],
                "opt": key[2],
                "tp": 0,
                "fn": 0,
                "fp": 0,
                "tn": 0,
            },
        )
        bucket["tp"] += int(row.get("true_positive", 0) or 0)
        bucket["fn"] += int(row.get("false_negative", 0) or 0)
        bucket["fp"] += int(row.get("false_positive", 0) or 0)
        bucket["tn"] += int(row.get("true_negative", 0) or 0)
    out = []
    for bucket in buckets.values():
        positives = bucket["tp"] + bucket["fn"]
        negatives = bucket["fp"] + bucket["tn"]
        bucket["recall"] = None if positives == 0 else bucket["tp"] / positives
        bucket["fpr"] = None if negatives == 0 else bucket["fp"] / negatives
        out.append(bucket)
    return sorted(out, key=lambda row: (row["dataset"], row["tool"], row["opt"]))


def _source_baseline_rows(summary: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for row in summary.get("rows", []) if isinstance(summary.get("rows"), list) else []:
        rows.append(
            {
                "sanitizer": row.get("sanitizer", row.get("tool", "")),
                "compiled": row.get("compiled", row.get("compiled_count", "")),
                "tp": row.get("true_positive", row.get("tp", 0)),
                "fn": row.get("false_negative", row.get("fn", 0)),
                "fp": row.get("false_positive", row.get("fp", 0)),
                "tn": row.get("true_negative", row.get("tn", 0)),
                "recall": row.get("recall"),
                "fpr": row.get("false_positive_rate", row.get("fpr")),
            }
        )
    if rows:
        return rows
    for name, block in sorted(summary.get("sanitizers", {}).items()):
        rows.append({"sanitizer": name, **block})
    return rows


def build_evaluation_expansion_summary(
    *,
    project_root: str | Path = PROJECT_ROOT,
    hard_negative_dir: str | Path | None = None,
    hard_negative_results_dir: str | Path | None = None,
    public_binary_scale_dir: str | Path | None = None,
    artifact_smoke_dir: str | Path | None = None,
) -> dict[str, Any]:
    root = Path(project_root)
    hard_manifest = {}
    if hard_negative_dir is not None:
        manifest_path = Path(hard_negative_dir) / "manifest.json"
        hard_manifest = _load_json(manifest_path)
    hard_runtime = {}
    if hard_negative_results_dir is not None:
        hard_runtime = _load_json(Path(hard_negative_results_dir) / "hard_negative_summary.json")
    public_scale = {}
    if public_binary_scale_dir is not None:
        public_scale = _load_json(Path(public_binary_scale_dir) / "analysis_cost_summary.json")
    artifact_smoke = {}
    if artifact_smoke_dir is not None:
        artifact_smoke = _load_json(Path(artifact_smoke_dir) / "artifact_smoke_summary.json")

    binary_batch = _load_json(root / "results/remote-2026-06-05/benign-usrbin-fp-1000-v1/batch_summary.json")
    standard_workload = _load_json(root / "results/remote-2026-06-10/standard-workload-1500-v1/benign_workload_summary.json")
    apps_workload = _load_json(root / "results/remote-2026-06-10/apps-workload-1000-v2/benign_workload_summary.json")
    source_baselines = _load_json(root / "results/remote-2026-06-10/source-sanitizer-baselines-v1/source_sanitizer_baselines.json")
    opt_matrix = _load_json(root / "results/remote-2026-06-05/optimization-matrix-full-v1/optimization_matrix_summary.json")
    exact_ablation = _load_json(root / "results/remote-2026-06-05/exact-replay-ablation-v1/exact_replay_ablation_summary.json")
    e9_v6 = _load_json(root / "results/remote-2026-06-11/e9patch-backend-matrix-v6-fix/e9patch_backend_matrix_summary.json")
    e9_v7 = _load_json(root / "results/remote-2026-06-11/e9patch-backend-matrix-v7-helper-site-tight/e9patch_backend_matrix_summary.json")
    e9_case_overhead = _load_json(root / "results/remote-2026-06-10/e9patch-case-overhead-v1/e9patch_case_overhead_summary.json")
    e9_micro_overhead = _load_json(root / "results/remote-2026-06-07/e9patch-overhead-v1/e9patch_overhead_summary.json")
    miss_v1 = _load_json(root / "results/remote-2026-06-10/e9patch-miss-priorities-v1/e9patch_miss_priorities.json")
    miss_v6 = _load_json(root / "results/remote-2026-06-11/e9patch-miss-priorities-v6-fix/e9patch_miss_priorities.json")
    miss_v7 = _load_json(root / "results/remote-2026-06-11/e9patch-miss-priorities-v7-helper-site/e9patch_miss_priorities.json")

    real_world_coverage = {
        "inventory_binaries": binary_batch.get("inventory_count", 0),
        "analyzed_binaries": binary_batch.get("analyzed_count", 0),
        "failed_binaries": binary_batch.get("failed_count", 0),
        "nondegraded_analyzed_binaries": binary_batch.get("nondegraded_analyzed_count", 0),
        "degraded_analyses": binary_batch.get("degraded_count", 0),
        "binaries_with_instrumentation": binary_batch.get("cases_with_instrumentation", 0),
        "binaries_with_fatal_checks": binary_batch.get("cases_with_fatal_checks", 0),
        "nondegraded_binaries_with_fatal_checks": binary_batch.get("nondegraded_cases_with_fatal_checks", 0),
        "total_objects": binary_batch.get("total_objects", 0),
        "total_fields": binary_batch.get("total_fields", 0),
        "total_high_confidence_array_fields": binary_batch.get("total_high_confidence_array_fields", 0),
        "total_instrumentation_points": binary_batch.get("total_instrumentation_points", 0),
        "total_fatal_checks": binary_batch.get("total_fatal_checks", 0),
        "point_counts_by_kind": binary_batch.get("point_counts_by_kind", {}),
    }

    skipped_taxonomy = [
        {
            "category": "analysis failed or timed out",
            "count": binary_batch.get("failed_count", 0),
            "source": "1000-binary /usr/bin static batch",
            "interpretation": "ELF could not be analyzed within the batch timeout or failed early.",
        },
        {
            "category": "disassembly truncated by budget",
            "count": binary_batch.get("disasm_truncated_count", 0),
            "source": "1000-binary /usr/bin static batch",
            "interpretation": "Large binaries exceeded conservative static-analysis budgets.",
        },
        {
            "category": "access-object scope capped",
            "count": binary_batch.get("access_object_scope_capped_count", 0),
            "source": "1000-binary /usr/bin static batch",
            "interpretation": "Too many recovered objects with fields; lower-priority access matching was skipped.",
        },
        {
            "category": "access objects skipped",
            "count": binary_batch.get("total_access_objects_skipped", 0),
            "source": "1000-binary /usr/bin static batch",
            "interpretation": "Object candidates skipped by the access-matching cap.",
        },
        {
            "category": "v6 E9Patch unsupported helper sites",
            "count": int(e9_v6.get("totals", {}).get("unsupported_pos", 0) or 0)
            + int(e9_v6.get("totals", {}).get("unsupported_neg", 0) or 0),
            "source": "E9Patch v6 matrix",
            "interpretation": "Optimized helper-site recovery gaps later closed by v7.",
        },
        {
            "category": "v7 E9Patch unsupported helper sites",
            "count": int(e9_v7.get("totals", {}).get("unsupported_pos", 0) or 0)
            + int(e9_v7.get("totals", {}).get("unsupported_neg", 0) or 0),
            "source": "E9Patch v7 matrix",
            "interpretation": "No remaining unsupported exact-replay rows in the final matrix.",
        },
    ]

    benign_runtime = [
        {
            "workload": "standard",
            "cases": standard_workload.get("case_count", 0),
            "executed": standard_workload.get("executed_count", 0),
            "unique_execs": standard_workload.get("unique_executable_count", 0),
            "with_metadata": standard_workload.get("with_metadata_count", 0),
            "reports": standard_workload.get("boasan_report_count", 0),
            "report_rate": standard_workload.get("boasan_report_rate"),
            "median_ratio": (standard_workload.get("runtime_overhead") or {}).get("median_ratio"),
        },
        {
            "workload": "apps",
            "cases": apps_workload.get("case_count", 0),
            "executed": apps_workload.get("executed_count", 0),
            "unique_execs": apps_workload.get("unique_executable_count", 0),
            "with_metadata": apps_workload.get("with_metadata_count", 0),
            "reports": apps_workload.get("boasan_report_count", 0),
            "report_rate": apps_workload.get("boasan_report_rate"),
            "median_ratio": (apps_workload.get("runtime_overhead") or {}).get("median_ratio"),
        },
    ]

    return {
        "real_world_static_coverage": real_world_coverage,
        "skipped_taxonomy": skipped_taxonomy,
        "hard_negative_suite": {
            "case_count": hard_manifest.get("case_count", len(hard_manifest.get("cases", []))),
            "features": [case.get("feature") for case in hard_manifest.get("cases", [])],
            "artifact": str(hard_negative_dir) if hard_negative_dir else None,
            "runtime_artifact": str(hard_negative_results_dir) if hard_negative_results_dir else None,
            "compiled_count": hard_runtime.get("compiled_count"),
            "analyzed_count": hard_runtime.get("analyzed_count"),
            "boasan_report_count": hard_runtime.get("boasan_report_count"),
            "false_positive_count": hard_runtime.get("false_positive_count"),
            "runtime_status": (
                "executed"
                if hard_runtime
                else "suite generated; run scripts/run_hard_negative_suite.sh on x86-64 Linux to execute binary-only replay"
            ),
        },
        "public_binary_scale": {
            "artifact": str(public_binary_scale_dir) if public_binary_scale_dir else None,
            "inventory_count": public_scale.get("inventory_count"),
            "analyzed_count": public_scale.get("analyzed_count"),
            "failed_count": public_scale.get("failed_count"),
            "degraded_count": public_scale.get("degraded_count"),
            "cases_with_instrumentation": public_scale.get("cases_with_instrumentation"),
            "cases_with_fatal_checks": public_scale.get("cases_with_fatal_checks"),
            "elapsed_sec": public_scale.get("elapsed_sec", {}),
            "max_rss_kb": public_scale.get("max_rss_kb", {}),
        },
        "artifact_smoke": {
            "artifact": str(artifact_smoke_dir) if artifact_smoke_dir else None,
            "status": artifact_smoke.get("status"),
            "hard_negative": artifact_smoke.get("hard_negative", {}),
            "evaluation_expansion": artifact_smoke.get("evaluation_expansion", {}),
        },
        "missed_case_taxonomy": {
            "initial": {
                "failure_count": miss_v1.get("input_failure_count", 0),
                "buckets": miss_v1.get("buckets", []),
            },
            "after_v6": {
                "failure_count": miss_v6.get("input_failure_count", 0),
                "buckets": miss_v6.get("buckets", []),
            },
            "final_v7": {
                "failure_count": miss_v7.get("input_failure_count", 0),
                "buckets": miss_v7.get("buckets", []),
            },
        },
        "source_sanitizer_baselines": _source_baseline_rows(source_baselines),
        "evidence_ablation_rows": exact_ablation.get("rows", []),
        "backend_ablation": {
            "v6": e9_v6.get("totals", {}),
            "v7": e9_v7.get("totals", {}),
        },
        "compiler_optimization_generality": _sum_matrix_by_opt(opt_matrix),
        "benign_runtime": benign_runtime,
        "overhead_breakdown": {
            "e9_case_overhead": {
                "case_count": e9_case_overhead.get("case_count", 0),
                "measured_count": e9_case_overhead.get("measured_count", 0),
                "median_ratio": e9_case_overhead.get("median_ratio"),
                "mean_ratio": e9_case_overhead.get("mean_ratio"),
                "max_ratio": e9_case_overhead.get("max_ratio"),
                "rows": e9_case_overhead.get("rows", []),
            },
            "e9_microbenchmark": e9_micro_overhead.get("rows", []),
        },
        "asan_field_padding_contextual_baseline": {
            "status": "scripted contextual baseline",
            "artifact": "scripts/run_asan_field_padding_baseline.sh",
            "scope": "C++ source-required ASan field-padding context; not a binary-only competitor and not applicable to C-only struct layouts without recompilation.",
        },
    }


def _fmt_rate(value: Any) -> str:
    if value is None:
        return "n/a"
    return f"{float(value):.3f}"


def render_evaluation_expansion_md(summary: dict[str, Any]) -> str:
    coverage = summary.get("real_world_static_coverage", {})
    lines = [
        "# BOASan Evaluation Expansion Pack",
        "",
        "## Real-World Static Coverage",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
    ]
    for key in (
        "inventory_binaries",
        "analyzed_binaries",
        "failed_binaries",
        "nondegraded_analyzed_binaries",
        "degraded_analyses",
        "binaries_with_instrumentation",
        "binaries_with_fatal_checks",
        "nondegraded_binaries_with_fatal_checks",
        "total_objects",
        "total_fields",
        "total_high_confidence_array_fields",
        "total_instrumentation_points",
        "total_fatal_checks",
    ):
        lines.append(f"| {key.replace('_', ' ')} | {coverage.get(key, 0)} |")
    lines.extend(["", "## Skipped and Unsupported Taxonomy", "", "| Category | Count | Source | Interpretation |", "| --- | ---: | --- | --- |"])
    for row in summary.get("skipped_taxonomy", []):
        lines.append(f"| {row['category']} | {row['count']} | {row['source']} | {row['interpretation']} |")

    public_scale = summary.get("public_binary_scale", {})
    elapsed = public_scale.get("elapsed_sec", {})
    rss = public_scale.get("max_rss_kb", {})
    lines.extend(
        [
            "",
            "## Public Binary Scale and Analysis Cost",
            "",
            f"- Artifact: `{public_scale.get('artifact')}`",
            f"- Inventory: `{_metric(public_scale.get('inventory_count'), 'n/a')}`",
            f"- Analyzed: `{_metric(public_scale.get('analyzed_count'), 'n/a')}`",
            f"- Failed: `{_metric(public_scale.get('failed_count'), 'n/a')}`",
            f"- Degraded: `{_metric(public_scale.get('degraded_count'), 'n/a')}`",
            f"- Cases with instrumentation: `{_metric(public_scale.get('cases_with_instrumentation'), 'n/a')}`",
            f"- Cases with fatal checks: `{_metric(public_scale.get('cases_with_fatal_checks'), 'n/a')}`",
            "",
            "| Cost Metric | Median | P95 | Max | Mean |",
            "| --- | ---: | ---: | ---: | ---: |",
            f"| Analysis seconds | {_fmt_rate(elapsed.get('median'))} | {_fmt_rate(elapsed.get('p95'))} | {_fmt_rate(elapsed.get('max'))} | {_fmt_rate(elapsed.get('mean'))} |",
            f"| Max RSS MB | {_fmt_rate((rss.get('median') or 0) / 1024 if rss.get('median') is not None else None)} | "
            f"{_fmt_rate((rss.get('p95') or 0) / 1024 if rss.get('p95') is not None else None)} | "
            f"{_fmt_rate((rss.get('max') or 0) / 1024 if rss.get('max') is not None else None)} | "
            f"{_fmt_rate((rss.get('mean') or 0) / 1024 if rss.get('mean') is not None else None)} |",
        ]
    )

    hard = summary.get("hard_negative_suite", {})
    lines.extend(
        [
            "",
            "## Hard-Negative Corner Cases",
            "",
            f"- Cases: `{hard.get('case_count', 0)}`",
            f"- Artifact: `{hard.get('artifact')}`",
            f"- Runtime artifact: `{hard.get('runtime_artifact')}`",
            f"- Runtime status: {hard.get('runtime_status')}",
            f"- Compiled: `{_metric(hard.get('compiled_count'), 'n/a')}`",
            f"- Analyzed: `{_metric(hard.get('analyzed_count'), 'n/a')}`",
            f"- BOASan reports: `{_metric(hard.get('boasan_report_count'), 'n/a')}`",
            f"- False positives: `{_metric(hard.get('false_positive_count'), 'n/a')}`",
            "",
        ]
    )

    smoke = summary.get("artifact_smoke", {})
    smoke_hard = smoke.get("hard_negative", {})
    lines.extend(
        [
            "## Artifact Smoke",
            "",
            f"- Artifact: `{smoke.get('artifact')}`",
            f"- Status: `{_metric(smoke.get('status'), 'n/a')}`",
            f"- Hard-negative cases: `{_metric(smoke_hard.get('case_count'), 'n/a')}`",
            f"- Hard-negative analyzed: `{_metric(smoke_hard.get('analyzed_count'), 'n/a')}`",
            f"- Hard-negative reports: `{_metric(smoke_hard.get('boasan_report_count'), 'n/a')}`",
            f"- Hard-negative false positives: `{_metric(smoke_hard.get('false_positive_count'), 'n/a')}`",
            "",
        ]
    )

    lines.extend(["## Evidence Ablation", "", "| Policy | TP | FN | FP | TN | Recall | FPR | Metadata |", "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"])
    for row in summary.get("evidence_ablation_rows", []):
        block = row.get("boasan", {})
        lines.append(
            f"| {row.get('policy')} | {block.get('true_positive', 0)} | {block.get('false_negative', 0)} | "
            f"{block.get('false_positive', 0)} | {block.get('true_negative', 0)} | "
            f"{_fmt_rate(block.get('recall'))} | {_fmt_rate(block.get('false_positive_rate'))} | "
            f"{row.get('binary_metadata_count', 0)} |"
        )

    backend = summary.get("backend_ablation", {})
    lines.extend(["", "## Backend Ablation", "", "| Stage | Cases | Supported | Patched | TP | FN | FP | TN | Unsupported |", "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"])
    for stage in ("v6", "v7"):
        totals = backend.get(stage, {})
        unsupported = int(totals.get("unsupported_pos", 0) or 0) + int(totals.get("unsupported_neg", 0) or 0)
        lines.append(
            f"| {stage} | {totals.get('cases', 0)} | {totals.get('supported', 0)} | {totals.get('patched', 0)} | "
            f"{totals.get('tp', 0)} | {totals.get('fn', 0)} | {totals.get('fp', 0)} | {totals.get('tn', 0)} | {unsupported} |"
        )

    missed = summary.get("missed_case_taxonomy", {})
    lines.extend(
        [
            "",
            "## Missed/Unsupported Case Taxonomy",
            "",
            "| Stage | Failure Rows | Bucket | Rows | Pos/Neg | Note |",
            "| --- | ---: | --- | ---: | --- | --- |",
        ]
    )
    for stage in ("initial", "after_v6", "final_v7"):
        block = missed.get(stage, {})
        buckets = block.get("buckets", []) or [{"title": "No remaining bucket", "row_count": 0, "positive_rows": 0, "negative_rows": 0, "paper_note": "No non-TP/TN rows in this stage."}]
        for bucket in buckets:
            lines.append(
                f"| {stage} | {block.get('failure_count', 0)} | {bucket.get('title', bucket.get('id', 'unknown'))} | "
                f"{bucket.get('row_count', 0)} | {bucket.get('positive_rows', 0)}/{bucket.get('negative_rows', 0)} | "
                f"{bucket.get('paper_note', '')} |"
            )

    lines.extend(["", "## Compiler and Optimization Generality", "", "| Dataset | Tool | Opt | TP | FN | FP | TN | Recall | FPR |", "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |"])
    for row in summary.get("compiler_optimization_generality", []):
        if row.get("tool") not in {"boasan_preload", "boasan_trap_patch", "asan"}:
            continue
        lines.append(
            f"| {row['dataset']} | {row['tool']} | {row['opt']} | {row['tp']} | {row['fn']} | {row['fp']} | {row['tn']} | {_fmt_rate(row.get('recall'))} | {_fmt_rate(row.get('fpr'))} |"
        )

    lines.extend(["", "## Overhead Breakdown", "", "| Scope | Count | Median | Mean | Max |", "| --- | ---: | ---: | ---: | ---: |"])
    e9_case = summary.get("overhead_breakdown", {}).get("e9_case_overhead", {})
    lines.append(
        f"| E9Patch exact safe controls | {e9_case.get('measured_count', 0)} | {_fmt_rate(e9_case.get('median_ratio'))}x | "
        f"{_fmt_rate(e9_case.get('mean_ratio'))}x | {_fmt_rate(e9_case.get('max_ratio'))}x |"
    )
    for row in summary.get("benign_runtime", []):
        lines.append(
            f"| {row['workload']} benign workload | {row.get('cases', 0)} | {_fmt_rate(row.get('median_ratio'))}x | n/a | n/a |"
        )
    lines.append("")
    return "\n".join(lines)


def write_evaluation_expansion_outputs(summary: dict[str, Any], out_dir: str | Path) -> None:
    output = Path(out_dir)
    output.mkdir(parents=True, exist_ok=True)
    write_json(output / "evaluation_expansion_summary.json", summary)
    (output / "evaluation_expansion_summary.md").write_text(render_evaluation_expansion_md(summary), encoding="utf-8")
