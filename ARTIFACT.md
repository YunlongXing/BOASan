# BOASan Reproducibility Guide

This guide describes how to reproduce the public BOASan artifact without using
paper-only files.

## 1. Basic Setup

```bash
git clone https://github.com/YunlongXing/BOASan.git
cd BOASan
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements-lock.txt
pip install -e '.[dev]'
```

Build the runtime:

```bash
./scripts/build_runtime.sh
```

Run unit tests:

```bash
python3 -m pytest tests/unit -q
```

Expected public-release result: `107 passed, 2 skipped`.

## 2. Docker Smoke Test

```bash
docker build -t boasan-artifact .
docker run --rm boasan-artifact
```

The default Docker command runs the unit tests.

## 3. Synthetic Examples

```bash
make -C tests/synthetic
boasan analyze tests/synthetic/intra_object_1 --out out/intra_object_1
boasan report out/intra_object_1
```

## 4. E9Patch Setup

E9Patch is optional for the core Python analysis tests but required for the
executable call-helper matrix.

```bash
scripts/install_e9patch.sh --apt
export PATH="$PWD/.tools/bin:$PATH"
e9tool --version
```

The public scripts default to `E9PATCH_REF=v1.0.0`; override it only if you are
intentionally testing another E9Patch revision.

## 5. Exact Replay Matrix

Generate exact replay runs:

```bash
python scripts/run_exact_replay_matrix.py \
  --out out/exact-replay-matrix-full-v2 \
  --opt O0 --opt O1 --opt O2 \
  --pie both \
  --stripped both \
  --jobs 2 \
  --timeout 240
```

Run E9Patch backend matrix:

```bash
bash scripts/run_e9patch_backend_matrix.sh \
  out/exact-replay-matrix-full-v2/runs \
  out/e9patch-backend-matrix-v7
```

Diagnose and export miss tables:

```bash
boasan e9-diagnose \
  --matrix-dir out/e9patch-backend-matrix-v7 \
  --out out/e9patch-diagnosis-v7

python scripts/export_e9patch_root_causes.py \
  --diagnosis out/e9patch-diagnosis-v7 \
  --out out/e9patch-root-causes-v7

python scripts/prioritize_e9patch_misses.py \
  --root-causes out/e9patch-root-causes-v7 \
  --out out/e9patch-miss-priorities-v7
```

Expected highlighted result for the public v7 artifact:

| Rows | Supported | Patched | TP | FN | FP | TN |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 180 | 180 | 180 | 96 | 0 | 0 | 84 |

## 6. Verify Published Summary Hashes

```bash
cd results/remote-2026-06-11
sha256sum -c SHA256SUMS
```

## Notes

- The CVE harnesses are extracted-function or source-adapted replays, not
  full-product exploit replays.
- Juliet/SARD and large benign corpora are not bundled; use the curation scripts
  with external datasets if needed.
- The repository intentionally excludes manuscript drafts and paper-only notes.
