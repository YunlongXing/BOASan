# Remote Experiment Snapshot: 2026-06-11

This snapshot records the E9Patch call-helper backend after the stripped
bulk/string, optimized OpenSSL field-size, and optimized helper-site recovery
fixes.

| Artifact | Purpose | Result |
| --- | --- | --- |
| `e9patch-backend-matrix-v6-fix/` | Full 12-configuration E9Patch matrix over 15 exact replay variants | 180 rows; 156 supported/patched; 84 TP, 0 FN, 0 FP, 72 TN; 12/12 unsupported +/- |
| `e9patch-diagnosis-v6-fix/` | Diagnosis of full matrix rows | Remaining misses are unsupported optimized helper-site coverage gaps |
| `e9patch-root-causes-v6-fix/` | Row-level root-cause export for non-TP/TN rows | 24 rows: 12 unsupported positives, 12 unsupported safe controls |
| `e9patch-miss-priorities-v6-fix/` | Fix-leverage buckets for remaining E9Patch misses | 16 PDFium optimized indexed rows and 8 optimized OpenSSL unstripped rows |
| `e9patch-targeted-fix-v1/` | Targeted rerun for previously prioritized E9Patch misses | 16/16 supported; 8 TP, 0 FN, 0 FP, 8 TN |
| `e9patch-target-helper-site-v7/` | Targeted rerun for the two remaining optimized helper-site buckets | 24/24 supported/patched; 12 TP, 0 FN, 0 FP, 12 TN |
| `e9patch-backend-matrix-v7-helper-site/` | Full 12-configuration E9Patch matrix after helper-site recovery | 180 rows; 180 supported/patched; 96 TP, 0 FN, 0 FP, 84 TN |
| `e9patch-backend-matrix-v7-helper-site-tight/` | Full matrix rerun after conservatively requiring prefix subfield evidence in the advanced-index fallback | Same 180/180 supported/patched result |
| `e9patch-diagnosis-v7-helper-site/` | Diagnosis of full v7 matrix rows | All rows are patched TP/TN; no unsupported or failed rows |
| `e9patch-root-causes-v7-helper-site/` | Row-level root-cause export for non-TP/TN rows | 0 rows |
| `e9patch-miss-priorities-v7-helper-site/` | Fix-leverage buckets for remaining E9Patch misses | 0 buckets |

Compared with the previous v5 matrix, patched false negatives dropped from 4
to 0, and total supported rows increased from 148/180 to 180/180. The v7
matrix removes the remaining 24 optimized helper-site coverage misses while
preserving zero false positives and zero false negatives.
