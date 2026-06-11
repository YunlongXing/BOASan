# E9Patch Backend Diagnosis

- Matrix: `/home/dragon/boasan_remote_test/e9patch-backend-matrix-v7-helper-site`
- Cases: `180`

## Outcomes

| Outcome | Count |
| --- | ---: |
| TN | 84 |
| TP | 96 |

## Reasons

| Reason | Count |
| --- | ---: |
| patched_true_negative | 84 |
| patched_true_positive | 96 |

## By Config

| Config | Reason Counts |
| --- | --- |
| o0_nopie_stripped | patched_true_negative=7, patched_true_positive=8 |
| o0_nopie_unstripped | patched_true_negative=7, patched_true_positive=8 |
| o0_pie_stripped | patched_true_negative=7, patched_true_positive=8 |
| o0_pie_unstripped | patched_true_negative=7, patched_true_positive=8 |
| o1_nopie_stripped | patched_true_negative=7, patched_true_positive=8 |
| o1_nopie_unstripped | patched_true_negative=7, patched_true_positive=8 |
| o1_pie_stripped | patched_true_negative=7, patched_true_positive=8 |
| o1_pie_unstripped | patched_true_negative=7, patched_true_positive=8 |
| o2_nopie_stripped | patched_true_negative=7, patched_true_positive=8 |
| o2_nopie_unstripped | patched_true_negative=7, patched_true_positive=8 |
| o2_pie_stripped | patched_true_negative=7, patched_true_positive=8 |
| o2_pie_unstripped | patched_true_negative=7, patched_true_positive=8 |

## By Access Kind

| Kind | Reason Counts |
| --- | --- |
| bulk_string | patched_true_negative=52, patched_true_positive=52 |
| indexed | patched_true_negative=24, patched_true_positive=36 |
| mixed | patched_true_negative=8, patched_true_positive=8 |
