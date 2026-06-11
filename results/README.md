# BOASan Public Result Summaries

This directory contains lightweight summaries only. Full per-case build trees,
patched binaries, and large logs are intentionally not included in the public
repository.

Current highlighted artifact:

- `remote-2026-06-11/e9patch-backend-matrix-v7-helper-site/`: full 12-config
  exact-replay E9Patch matrix summary, 180/180 supported and patched.
- `remote-2026-06-11/e9patch-backend-matrix-v7-helper-site-tight/`: rerun after
  conservatively requiring prefix subfield evidence in the advanced-index
  fallback, same 180/180 result.
- `remote-2026-06-11/e9patch-target-helper-site-v7/`: targeted 24-row rerun for
  the two optimized helper-site recovery buckets.
- `remote-2026-06-11/e9patch-root-causes-v7-helper-site/`: final non-TP/TN
  export, currently zero rows.
- `remote-2026-06-11/e9patch-miss-priorities-v7-helper-site/`: final miss
  priority export, currently zero buckets.

Verify summary hashes with:

```bash
cd results/remote-2026-06-11
sha256sum -c SHA256SUMS
```
