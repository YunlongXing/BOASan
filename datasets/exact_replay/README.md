# Exact Replay Harnesses

This directory contains verified extracted-function or source-adapted replay
harnesses used by BOASan's exact-replay experiments. These are not full-product
exploit replays. Each harness preserves the vulnerable field layout and access
shape needed to test binary-only intra-object overflow detection.

Current verified replay set:

| CVE | Harness | Safe trigger(s) | Overflow trigger(s) | Scope |
| --- | --- | --- | --- | --- |
| CVE-2022-3628 | `cve_2022_3628_brcmfmac_iflist_exact_function_replay.c` | `15` | `16`, `17` | extracted Linux brcmfmac vulnerable function |
| CVE-2015-1359 | `cve_2015_1359_pdfium_fontglobals_exact_function_replay.c` | `4` | `5` | extracted PDFium font-globals function |
| CVE-2018-1160 | `cve_2018_1160_netatalk_dsi_opensession_exact_function_replay.c` | `4` | `12` | extracted Netatalk DSI OpenSession logic |
| CVE-2023-49287 | `cve_2023_49287_tinydir_file_open_exact_function_replay.c` | `63` | `80` | extracted TinyDir path-copy function |
| CVE-2024-26889 | `cve_2024_26889_linux_hci_dev_info_exact_function_replay.c` | `7` | `16` | extracted Linux Bluetooth device-info copy |
| CVE-2022-3602 | `cve_2022_3602_3786_openssl_a2ulabel_exact_function_replay.c` | `3602-safe` | `3602-overflow` | source-adapted OpenSSL `ossl_a2ulabel` replay |
| CVE-2022-3786 | `cve_2022_3602_3786_openssl_a2ulabel_exact_function_replay.c` | `3786-safe` | `3786-overflow` | source-adapted OpenSSL `ossl_a2ulabel` replay |

The manifest files describe ground-truth field ranges, expected outcomes, and
references. Remote absolute paths in the manifests are historical artifact
locations from the original experiment machine; they are not required for local
reproduction.

Typical matrix generation:

```bash
python scripts/run_exact_replay_matrix.py \
  --out out/exact-replay-matrix-full-v2 \
  --opt O0 --opt O1 --opt O2 \
  --pie both \
  --stripped both \
  --jobs 2 \
  --timeout 240
```

Then run the E9Patch backend matrix with:

```bash
bash scripts/run_e9patch_backend_matrix.sh \
  out/exact-replay-matrix-full-v2/runs \
  out/e9patch-backend-matrix-v7
```
