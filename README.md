# BOASan

BOASan is a research prototype for Binary Object-Aware AddressSanitizer.
It targets x86-64 Linux ELF binaries when source code is unavailable and
compiler-assisted field metadata does not exist.

## Problem

AddressSanitizer is very effective at detecting object-boundary violations:
heap out-of-bounds, stack out-of-bounds, global out-of-bounds, and use after
free. Its normal granularity, however, is the allocated object. It can miss
intra-object overflow, where one field overwrites a neighboring field while
the access still stays inside the same allocation.

## Example

```c
struct Packet {
    char header[16];
    int flag;
};

int main(void) {
    struct Packet *p = malloc(sizeof(struct Packet));
    p->header[20] = 'A';
    free(p);
}
```

`header[20]` corrupts `flag`, but the write remains inside the allocated
`struct Packet` object. Traditional ASan may not report this because the
allocation boundary is not crossed.

## BOASan Idea

BOASan recovers sanitizer-oriented field ranges from binary evidence, then
emits field-sensitive checks for high-confidence accesses. It does not try to
reconstruct complete C/C++ types. The MVP focuses on enough layout information
to protect likely arrays and bulk-memory targets:

1. Load ELF sections, symbols, relocations, and imported functions.
2. Disassemble `.text` with Capstone and build instruction/function IR.
3. Recover heap, stack, and global object candidates.
4. Recover field candidates from constant offsets, indexed accesses, `lea`,
   and memory API calls such as `memcpy` and `memset`.
5. Select memory accesses that may cross a recovered field boundary.
6. Generate an instrumentation plan calling `boasan_check_field`.

The current prototype also includes conservative alias tracking for common
register moves, `lea`, add/sub pointer arithmetic, simple conditional moves,
and call-clobbered registers. This is intentionally lighter than symbolic
execution, but it handles typical compiler output where a heap object pointer
is saved to a stack slot, reloaded into a callee-saved register, adjusted to a
field base, and then used by an indexed access or memory routine.

The runtime check API accepts object and field bounds directly:

```c
boasan_check_field(base, object_size, field_offset, field_size,
                   effective_addr, access_size, is_write, "0xADDR");
```

For backends that only have the effective address at the patch site, the
runtime now also exposes a lookup path:

```c
boasan_check_field_lookup(field_offset, field_size,
                          effective_addr, access_size, is_write, "0xADDR");
```

Reports include confidence bands for recovered fields, fatal check counts,
optional warning counts, and instrumentation point counts by kind. The fatal
policy remains conservative: fatal checks require a known-size heap object,
a high-confidence array field, and sufficient access evidence. Selected
indexed reads can also receive fatal checks when the field and access match
unambiguously. Other potential cross-field cases remain optional warnings.

## Current MVP Limitations

- x86-64 ELF only.
- Best-effort function recovery from symbols, call targets, prologues, and
  returns.
- Heap structs first; stack and global recovery are heuristic.
- Constant offsets and indexed array fields are the strongest supported
  evidence.
- Instrumentation plan generation remains the stable interface between
  recovery and backends.
- E9Patch support includes a call-helper path that compiles helpers with
  `e9compile.sh` and applies address-specific `e9tool` rules for selected
  indexed and bulk/string checks. Coverage depends on recovering the field
  bounds and live operands at each patch site.

## How To Run

```bash
git clone https://github.com/YunlongXing/BOASan.git
cd BOASan
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
```

Build the runtime:

```bash
./scripts/build_runtime.sh
```

Build synthetic binaries:

```bash
make -C tests/synthetic
```

Run the full BOASan pipeline:

```bash
boasan analyze tests/synthetic/intra_object_1 --out out/
boasan report out/
```

Convenience commands:

```bash
boasan build-runtime
boasan instrument-plan tests/synthetic/intra_object_1 --out out/
boasan run-synthetic
```

Curate a Juliet/SARD intra-object candidate dataset from an extracted Juliet
C/C++ tree:

```bash
boasan curate-juliet \
  --root /path/to/Juliet_Test_Suite/C \
  --out datasets/juliet-intra-object \
  --copy-sources
```

The curation pass selects high-confidence `CWE805_*_struct_*` seeds and
medium-confidence `CWE121/122/124/126/127` cases whose source contains
struct/class array-field evidence. It writes:

- `manifest.json`
- `cases.jsonl`
- `summary.md`
- `cases/` when `--copy-sources` is used

Compile and analyze the curated `CWE122_*_CWE805_struct_*` heap subset:

```bash
boasan batch-juliet-cwe805 \
  --manifest datasets/juliet-intra-object/manifest.json \
  --juliet-root /path/to/Juliet_Test_Suite/C \
  --out out/juliet-cwe122-cwe805-struct-batch
```

The batch output includes `batch_summary.json`, `case_results.jsonl`,
`case_results.json`, `summary.md`, and per-case BOASan analysis directories.

Run the source-assisted Juliet runtime oracle for the same subset:

```bash
boasan juliet-source-assisted \
  --manifest datasets/juliet-intra-object/manifest.json \
  --juliet-root /path/to/Juliet_Test_Suite/C \
  --out out/juliet-source-assisted \
  --limit 20 \
  --keep-build
```

This backend rewrites selected Juliet sources before compilation. Struct/class
array fields use `boasan_check_field`; the official Juliet
`CWE122/CWE805_struct_heap` cases mostly overflow a heap array of structs, so
that path registers the malloc object and emits `boasan_check_object` checks
before loop and bulk-copy writes. It is a source-assisted ground-truth oracle for
validating BOASan's runtime/reporting path, not the final binary rewriting
backend. Outputs include `source_runtime_summary.json`,
`source_runtime_results.jsonl`, transformed sources under `build/` when
`--keep-build` is set, and `summary.md`.

Generate and run a strict true intra-object benchmark:

```bash
boasan make-true-intraobject --out datasets/true-intraobject --case-count 120
boasan run-true-intraobject \
  --suite datasets/true-intraobject \
  --out out/true-intraobject-experiment
```

This benchmark generates parameterized heap cases using
`struct Packet { char header[N]; int flag; }`; positive cases write past
`header[N]` into `flag` while staying inside `sizeof(Packet)`. By default it
emits 120 cases across 10 field sizes, six operation families, and paired
positive/negative controls. The experiment runs four tracks:

- `asan`: compile with AddressSanitizer for the object-boundary baseline.
- `boasan_preload`: a minimal binary runtime backend using `LD_PRELOAD`,
  `malloc`/bulk-API wrappers, and sidecar field metadata generated from the
  binary analysis for recovered bulk/string array fields.
- `boasan_trap_patch`: a minimal instruction-level binary backend that rewrites
  supported indexed immediate stores to `int3` traps. The BOASan runtime handles
  `SIGTRAP`, reconstructs the effective address, checks the recovered field
  boundary, emulates the original store, and resumes execution.
- `source_oracle`: source-assisted BOASan checks as an upper-bound oracle for
  field-sensitive runtime behavior, including indexed stores.

Outputs include `experiment_summary.json`, `experiment_results.jsonl`,
`experiment_results.json`, and `summary.md` with recall and false-positive-rate
metrics plus per-pattern breakdowns.

You can also apply the trap backend manually after `boasan analyze`:

```bash
boasan analyze ./a.out --out out/a.out-analysis --no-analysis-budget
boasan preload-metadata \
  --analysis-dir out/a.out-analysis \
  --metadata out/a.out.boasan-preload.meta \
  --summary out/a.out.boasan-preload.json
boasan trap-patch \
  --binary ./a.out \
  --analysis-dir out/a.out-analysis \
  --out out/a.out.boasan-trap \
  --metadata out/a.out.boasan-trap.meta
LD_PRELOAD=build/runtime/libboasan_rt.so \
BOASAN_PRELOAD_METADATA=out/a.out.boasan-preload.meta \
BOASAN_TRAP_METADATA=out/a.out.boasan-trap.meta \
out/a.out.boasan-trap
```

`preload-metadata` requires a detailed analysis directory, so do not use
`--compact` for that analysis. By default it emits only high-confidence heap
array fields with bulk/string evidence, which keeps the preload runtime scoped
to `memcpy`/`memmove`/`memset`/`strcpy`/`strncpy` checks. Pass
`--include-indexed-fields` when a backend such as the trap patcher also needs
indexed array-field layout metadata for object registration.

For a real E9Patch smoke on an exact replay run directory:

```bash
./scripts/install_e9patch.sh
./scripts/run_e9patch_replay.sh \
  /path/to/exact-replay-run/cve_2022_3628_idx16_overflow \
  .tools/bin/e9tool \
  --safe 15 --overflow 16
```

This writes `e9patch_call/` with `boasan_e9_checks.c`, compiled helper module,
E9Patch rules, `native.e9call`, safe/overflow logs, and
`e9patch_call_replay_summary.json`. The current helper path does not require
`LD_PRELOAD`; it prints a BOASan-style report and aborts on a field-boundary
violation.

Run BOASan over an arbitrary x86-64 ELF corpus such as LAVA-M binaries or
Linux-ported CGC challenge binaries:

```bash
boasan batch-binaries \
  --root /path/to/corpus \
  --out out/binary-corpus-batch \
  --jobs 4
```

This command inventories ELF binaries, records nearby trigger-input or PoV
hints such as LAVA-M `CRASH_INPUT`/`inputs` and CGC `pov_*`/`poller`, then runs
BOASan analysis for each x86-64 binary. Corpus batches default to compact
per-binary output and large-binary budgets so oversized functions do not stall
the whole run. Important knobs:

- `--jobs N`: run up to `N` analysis subprocesses in parallel.
- `--timeout SEC`: per-binary timeout.
- `--max-disasm-instructions N`: stop disassembly after `N` instructions.
- `--max-text-bytes N`: disassemble at most `N` `.text` bytes.
- `--max-cfg-nodes N`: omit CFG JSON for functions above `N` instructions.
- `--max-function-instructions N`: skip high-cost recovery for oversized functions.
- `--max-analyzed-instructions N`: cap total instructions analyzed per binary.
- `--max-access-objects N`: cap objects considered during access recovery.
- `--no-compact`: write full `disasm.json`/`objects.json`/`fields.json`/`accesses.json`.
- `--no-analysis-budget`: disable large-binary degradation.

Reports and batch summaries include `degraded`, skipped-function counts, and
skipped-instruction counts when a budget is applied.

Generate and run a starter real-CVE corpus:

```bash
boasan collect-cve-candidates --out datasets/cve
boasan run-cve-corpus \
  --manifest datasets/cve/manifest.yaml \
  --out out/cve-corpus
```

The initial CVE corpus contains CVE-derived userland harnesses for public
intra-object overflow advisories such as `CVE-2022-3628` and `CVE-2023-26075`.
These harnesses preserve the vulnerable object/field layout and overflow shape,
but they are not exact vulnerable-product replays. Add exact repro cases to the
same manifest with original source or binary, vulnerable version, fixed version,
trigger inputs, and `mode: exact_repro`.

`run-cve-corpus` compiles source cases, runs BOASan binary analysis, runs an
LD_PRELOAD metadata backend using binary-recovered bulk/string metadata when
available, falls back to manifest field metadata for existing derived harnesses,
builds an ASan baseline, and runs a source-assisted BOASan oracle for source cases. Outputs
include `cve_summary.json`, `cve_results.jsonl`, `cve_results.json`, and
`summary.md`.

Aggregate paper-style evidence:

```bash
boasan batch-binaries --root /bin --out out/benign-bin-fp --limit 50 --jobs 4
boasan paper-eval \
  --true-experiment out/true-intraobject-experiment \
  --cve-run out/cve-corpus \
  --benign-batch out/benign-bin-fp \
  --measure-overhead \
  --overhead-iterations 7 \
  --out out/paper-eval

boasan source-available-eval \
  --true-experiment out/true-intraobject-experiment \
  --cve-run out/cve-corpus \
  --out out/source-available-eval

boasan ablation-eval \
  --true-experiment out/true-intraobject-experiment \
  --cve-run out/cve-corpus \
  --source-available out/source-available-eval \
  --out out/ablation-eval

boasan optimization-matrix \
  --true-suite datasets/true-intraobject \
  --cve-manifest datasets/cve/manifest.yaml \
  --opt O0 --opt O1 --opt O2 --opt O3 \
  --pie both \
  --stripped both \
  --out out/optimization-matrix

boasan exact-replay-template --out out/exact-replay
boasan exact-replay-summary \
  --manifest out/exact-replay/exact_replay_manifest.json \
  --out out/exact-replay-summary
```

The paper evaluation pack writes `paper_eval_summary.json` and
`paper_eval_summary.md`. It separates exact-CVE replay from CVE-derived
harnesses, reports the binary backend metrics, aggregates runtime false
positives, records a benign binary static FP proxy, measures negative-control
runtime overhead for the preload backend, and derives a simple ablation from the
true intra-object benchmark's bulk/string/indexed pattern breakdown.
The source-available comparison pack writes `source_available_summary.json` and
`source_available_summary.md`, separating source-required ASan/source-oracle
baselines from binary-only BOASan results.
The ablation, optimization-matrix, and exact-replay commands generate the
additional tables needed for a stronger paper artifact: component contribution,
optimization robustness, and verified exact-CVE replay accounting.

The `analyze` command writes:

- `disasm.json`
- `objects.json`
- `fields.json`
- `accesses.json`
- `instrumentation_plan.json`
- `instrumentation_plan.md`
- `report.json`
- `report.md`

## Synthetic Expectations

- `intra_object_1.c`: loop writes 20 bytes into `header[16]`; BOASan should
  recover `header` as an array field and plan an indexed field check.
- `intra_object_2.c`: `memset(m->data, 0, 40)` crosses `data[32]`; BOASan
  should plan a bulk field check.
- `no_bug_1.c`: accesses `flag` and `header[0]` normally; BOASan should avoid
  fatal overflow checks for those fixed in-field accesses.

## Debug Commands

Single-stage commands are available for inspecting intermediate artifacts:

```bash
python -m boasan.cli disasm tests/synthetic/intra_object_1 -o out/disasm.json
python -m boasan.cli objects tests/synthetic/intra_object_1 -o out/objects.json
python -m boasan.cli fields tests/synthetic/intra_object_1 -o out/fields.json
python -m boasan.cli accesses tests/synthetic/intra_object_1 -o out/accesses.json
python -m boasan.cli plan tests/synthetic/intra_object_1 \
  --json-output out/instrumentation_plan.json \
  --md-output out/instrumentation_plan.md
```
