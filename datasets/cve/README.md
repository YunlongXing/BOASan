# BOASan CVE Corpus

This directory is a starter corpus for real-CVE evaluation.
The bundled cases are CVE-derived userland harnesses, not exact vulnerable product replays.
Use `mode: exact_repro` for future cases that include the original vulnerable version and trigger input.

## Cases

- `cve_2022_3628_brcmfmac_derived_overflow` `CVE-2022-3628` `derived_harness` bug: Derived brcmfmac USB event buffer overflow into adjacent callback state
- `cve_2022_3628_brcmfmac_derived_no_bug` `CVE-2022-3628` `negative_control` negative: Negative control for the brcmfmac-derived layout
- `cve_2023_26075_shannon_msgcodec_derived_overflow` `CVE-2023-26075` `derived_harness` bug: Derived NrmmMsgCodec service-area-list field overflow
- `cve_2023_26075_shannon_msgcodec_derived_no_bug` `CVE-2023-26075` `negative_control` negative: Negative control for the Shannon-derived layout
- `cve_2023_26076_shannon_sm_pco_derived_overflow` `CVE-2023-26076` `derived_harness` bug: Derived NrSmPcoCodec reserved-options field overflow
- `cve_2023_26076_shannon_sm_pco_derived_no_bug` `CVE-2023-26076` `negative_control` negative: Negative control for the Shannon SM PCO derived layout
- `cve_2023_26072_shannon_emergency_list_derived_overflow` `CVE-2023-26072` `derived_harness` bug: Derived emergency-number-list heap field overflow
- `cve_2023_26072_shannon_emergency_list_derived_no_bug` `CVE-2023-26072` `negative_control` negative: Negative control for the Shannon emergency-list derived layout
- `cve_2023_26073_shannon_extended_emergency_derived_overflow` `CVE-2023-26073` `derived_harness` bug: Derived extended-emergency-number-list field overflow
- `cve_2023_26073_shannon_extended_emergency_derived_no_bug` `CVE-2023-26073` `negative_control` negative: Negative control for the Shannon extended-emergency derived layout
- `cve_2023_26074_shannon_access_category_derived_overflow` `CVE-2023-26074` `derived_harness` bug: Derived operator-defined access-category field overflow
- `cve_2023_26074_shannon_access_category_derived_no_bug` `CVE-2023-26074` `negative_control` negative: Negative control for the Shannon access-category derived layout
- `cve_2023_49287_tinydir_derived_overflow` `CVE-2023-49287` `derived_harness` bug: Derived tinydir_file_open path field overflow
- `cve_2023_49287_tinydir_derived_no_bug` `CVE-2023-49287` `negative_control` negative: Negative control for the TinyDir-derived layout
- `cve_2015_1359_pdfium_derived_overflow` `CVE-2015-1359` `derived_harness` bug: Derived PDFium glyph-name off-by-one field overflow
- `cve_2015_1359_pdfium_derived_no_bug` `CVE-2015-1359` `negative_control` negative: Negative control for the PDFium-derived layout
- `cve_2022_3602_openssl_punycode_derived_overflow` `CVE-2022-3602` `derived_harness` bug: Derived OpenSSL punycode four-byte field overflow
- `cve_2022_3602_openssl_punycode_derived_no_bug` `CVE-2022-3602` `negative_control` negative: Negative control for the OpenSSL CVE-2022-3602 derived layout
- `cve_2022_3786_openssl_punycode_derived_overflow` `CVE-2022-3786` `derived_harness` bug: Derived OpenSSL punycode variable-length field overflow
- `cve_2022_3786_openssl_punycode_derived_no_bug` `CVE-2022-3786` `negative_control` negative: Negative control for the OpenSSL CVE-2022-3786 derived layout
