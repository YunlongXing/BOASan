# E9Patch Backend Robustness Matrix

- Runs root: `/home/dragon/boasan_remote_test/exact-replay-matrix-full-v2/runs`
- Include bulk/string lowering: `True`
- Configs requested: `12`
- Total cases: `180`
- Total supported: `180`

| Config | Cases | Supported | Patched | TP | FN | FP | TN | Unsupported +/- |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| o0_nopie_unstripped | 15 | 15 | 15 | 8 | 0 | 0 | 7 | 0/0 |
| o0_nopie_stripped | 15 | 15 | 15 | 8 | 0 | 0 | 7 | 0/0 |
| o0_pie_unstripped | 15 | 15 | 15 | 8 | 0 | 0 | 7 | 0/0 |
| o0_pie_stripped | 15 | 15 | 15 | 8 | 0 | 0 | 7 | 0/0 |
| o1_nopie_unstripped | 15 | 15 | 15 | 8 | 0 | 0 | 7 | 0/0 |
| o1_nopie_stripped | 15 | 15 | 15 | 8 | 0 | 0 | 7 | 0/0 |
| o1_pie_unstripped | 15 | 15 | 15 | 8 | 0 | 0 | 7 | 0/0 |
| o1_pie_stripped | 15 | 15 | 15 | 8 | 0 | 0 | 7 | 0/0 |
| o2_nopie_unstripped | 15 | 15 | 15 | 8 | 0 | 0 | 7 | 0/0 |
| o2_nopie_stripped | 15 | 15 | 15 | 8 | 0 | 0 | 7 | 0/0 |
| o2_pie_unstripped | 15 | 15 | 15 | 8 | 0 | 0 | 7 | 0/0 |
| o2_pie_stripped | 15 | 15 | 15 | 8 | 0 | 0 | 7 | 0/0 |
| **total** | 180 | 180 | 180 | 96 | 0 | 0 | 84 | 0/0 |

## Notes

- `Unsupported` means BOASan did not lower a concrete E9Patch call-helper check for that case/configuration.
- Unsupported positives are backend coverage misses, not runtime false negatives.
- Patched binaries are produced under each per-config output directory.
