# Validation report — 2026-12-16

Source: LogLens branch `feat/scsi-decode-and-cert-scan`, base commit
`bbcf75548756eec0a7d277e45b93dc4d68e4d7b7`.
Environment: Windows, Python 3.12.10, native OpenSSL 3.5.6.

All nine synthetic bundles were built. Each has 18–19 files. Total compressed size
is 60,507 bytes; the largest archive is 11,955 bytes. Their extracted file payloads
total 913,694 bytes. Every archive and extracted payload is below the enforced
2,000,000,000-byte per-bundle ceiling. Actual sizes and SHA-256 hashes appear in
`bundles/manifest.json`.

The nine case contracts have **7 passes and 2 ranking failures**. The integration
script has **13 tests passed and 2 failed**. E3 correctly decodes DATA PROTECT / thin
space allocation failure, but `esx.datastore_full` (83.4) ranks above
`esx.scsi_sense` (62.0). V3 correctly detects PNID missing from SAN, but
`vc.host_disc` (84.2) and `esx.cert` (80.2) rank above `cert.pnid_missing` (63).
No fixtures or expected assertions were weakened. No existing `lvx/` source was
changed. The smallest proposed causal-ordering fixes are described in [CASES.md](CASES.md).

Other checks passed: decoded sense names, E2 TIMEOUT/ABORT and opcodes, E4 harmless
flag with PSOD first, E5 unknown/vendor wording, fixed certificate expiry offsets,
PEM/text agreement, healthy H1 with no findings, file counts and archive safety,
size guard rejection, missing-OpenSSL skips, and byte-identical repeat builds.
OpenSSL readback independently confirmed V1 expiry and V3's lab-only SAN.

Every `tests/test_*.py` script was attempted, including `python tests/test_all.py`.
After rechecking environment-related failures, the consolidated result across
18 scripts is **230 tests: 227 passed, 2 failed, 1 skipped, 0 errors**.
Each script is counted once using its final result, not once per rerun.
The Vates accuracy subtest additionally completed **340/340 checks (100%) across
85 scenarios**, taking 386.4 seconds; its containing script passed all 24 tests.

## Final per-script results

| Script | Tests | Result | Skipped |
| --- | ---: | --- | ---: |
| `tests/test_all.py` | 47 | PASS | 0 |
| `tests/test_case_pack.py` | 10 | PASS | 0 |
| `tests/test_certs.py` | 2 | PASS | 0 |
| `tests/test_injected_faults.py` | 2 | PASS | 0 |
| `tests/test_live.py` | 14 | PASS | 0 |
| `tests/test_packs.py` | 9 | PASS | 0 |
| `tests/test_scsi.py` | 8 | PASS | 0 |
| `tests/test_scsi_cert_cases.py` | 15 | FAIL (2 failures, 0 errors) | 0 |
| `tests/test_templates.py` | 10 | PASS | 0 |
| `tests/test_ten_case.py` | 4 | PASS | 0 |
| `tests/test_vates.py` | 24 | PASS | 0 |
| `tests/test_vates_api.py` | 9 | PASS | 0 |
| `tests/test_vates_core.py` | 39 | PASS | 0 |
| `tests/test_vates_templates.py` | 9 | PASS | 0 |
| `tests/test_vates_ui.py` | 1 | PASS | 1 |
| `tests/test_verdicts_api.py` | 5 | PASS | 0 |
| `tests/test_virtual_estate.py` | 6 | PASS | 0 |
| `tests/test_vtoolbox.py` | 16 | PASS | 0 |

## Environment limitations and rechecks

The initial sandbox run encountered a PDF-tool Windows DLL relocation error in
`test_all.py`, and rejected the sandbox's special temporary-path characters in
shell-based `test_live.py`, `test_packs.py`, and `test_vtoolbox.py` checks. All four
scripts passed in the normal Windows environment without source changes.
The initial runner's 180-second limit interrupted the long Vates accuracy test;
a subsequent 60-second probe was also too short. Its unrestricted extended run
completed in 396.244 seconds and passed. The reusable validation runner now allows
900 seconds for that script and 300 seconds for others.

The UI test was skipped because the required Node/global Playwright setup was
unavailable to that test. Browser UI behavior was not verified. No software was
installed. The MSYS OpenSSL executable could not run inside the sandbox; the
existing native `mingw64/bin/openssl.exe` worked and was placed first on PATH for
certificate generation and tests.

Raw initial logs and normal-environment recheck logs remain locally under
`validation/` and `validation/rechecks/`. `final-suite-results.json` records the
consolidated results; `suite-results.json` preserves the initial run. Per-case
Markdown/HTML analyses and `case-results.json` contain only these synthetic cases.
The ZIP includes summaries and synthetic case reports; raw legacy test logs stay
local. This is a local working copy; nothing was pushed to GitHub.
