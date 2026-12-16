# Synthetic ESXi / vCenter SCSI and certificate cases

Nine entirely invented bundles for LogLens branch `feat/scsi-decode-and-cert-scan`,
base commit `bbcf75548756eec0a7d277e45b93dc4d68e4d7b7`.
No customer records, real hosts, case data, or copied KB prose are included.
Hostnames use `example.test`; addresses use the documentation networks
`192.0.2.0/24` and `198.51.100.0/24`. The device identifier is invented.

Each bundle has 18–19 regular files, normal operational chatter, a concentrated
incident, and unrelated warnings four days earlier. E4 additionally contains 673
optional ATA command failures at 15-minute intervals over exactly seven days.

The maximum is **2,000,000,000 bytes per bundle**, checked independently for the
compressed archive and the sum of extracted file sizes. This is a ceiling;
the fixtures are intentionally compact. `bundles/manifest.json` records actual
sizes, file counts and SHA-256 checksums. No padding or real support data is used.

Build from the repository root:

```sh
python tools/build_scsi_cert_cases.py examples/scsi-cert/bundles
python tests/test_scsi_cert_cases.py -v
python tools/run_scsi_cert_validation.py
```

Only Python standard-library modules are imported. OpenSSL is used to sign test
certificates with fixed dates, serials and a deliberately published fixture key.
Use `--openssl /path/to/openssl` if necessary. Without OpenSSL, the five ESXi
bundles are generated and V1/V2/V3/H1 are explicitly recorded as skipped in the
manifest; their integration tests skip. An installed but malfunctioning OpenSSL
raises an error. The fixture key is public test material, never a deployment key,
and is never included inside a bundle. No software installation is required.

Certificate validity is fixed relative to the incident, never relative to the
generation date. Always analyze with the UTC anchor from `CASE.json`. V1 Machine
SSL expires on 2026-11-29 at 14:05 UTC; V2 STS expires on 2026-12-21 at 14:05 UTC;
the other certificates expire on 2028-01-05 at 14:05 UTC (400 days later).
Two successive builds were checked byte for byte, including the certificates.

## Layout limitations

File names and layouts are **approximations of real vm-support/vc-support bundles**,
chosen to exercise the actual readers in `lvx/scsi.py`, `lvx/certs.py` and
`lvx/rules.py`. They are not vendor-generated support captures. These details
are intentionally approximate or version dependent:

- `commands/esxcli_storage_core_device_list.txt`, path/filesystem command names,
  and `commands/service-control_status.txt` are illustrative collector names.
- `vmfs/volumes/DS-PROD-02/vm01/vmware.log` uses a datastore label instead of a
  version-specific volume UUID and collection prefix.
- `etc/ssl/machine.crt` and `etc/ssl/sts.pem` represent exported certificates;
  actual VECS/STS storage and support-collection paths vary by appliance version.
- `commands/vecs-cli_entry_list_text.txt` is an invented, normalized text export.
  It places Subject before Not After as requested and as the current text parser
  expects. Raw `openssl x509 -text` commonly prints these in another order.
- `var/log/vmware/sso/vmware-sts-idmd.log`, envoy, vmon, log rotation names and
  process chatter are representative, not verified collector inventories.
- The certificates are self-signed test objects, not a VMCA or STS trust chain.
  These cases test expiry and PNID/SAN checks, not chain or EKU validation.
- The `@BlueScreen` line is invented; there is no binary crash dump or real
  backtrace. All code/status combinations were specified for decoder testing.

## Manual confirmation

Extract the relevant `.tgz` into a fresh directory, then run each case's commands
from that directory. The greps below use a POSIX shell; on Windows use Git Bash
or equivalent file searches. The archive members have no enclosing directory.
The incident anchor for every case except E4 is **2026-12-01T14:05:00Z**
(epoch **1796133900**). E4 uses **2026-12-01T03:12:00Z** (epoch **1796094720**).

## E1 — Medium error

Ticket: “VMs on datastore DS-PROD-02 hang during writes since 14:05”.
Incident: 2026-12-01T14:05:00Z. Expected first: `esx.scsi_sense`.
Fault: `var/run/log/vmkernel.log` contains 60 WRITE(10) failures to the same
invented naa device between the incident and +531 seconds.
SCSI decoded: WRITE(10), CHECK CONDITION, **MEDIUM ERROR / Unrecovered read error**.
The read-error ASC label is retained even though the submitted command is WRITE(10).

```sh
grep -c 'Valid sense data: 0x3 0x11 0x0' var/run/log/vmkernel.log
grep 'Cmd(.* 0x2a,.*failed H:0x0 D:0x2 P:0x0' var/run/log/vmkernel.log | head -3
grep -A6 'naa.600a0b80001234560000000000000001' commands/esxcli_storage_core_device_list.txt
```

## E2 — HBA timeouts

Ticket: “storage very slow, VMs freezing”. Incident: 2026-12-01T14:05:00Z.
Expected first: `esx.scsi_sense`. Fault: `var/run/log/vmkernel.log`, 60 failures
alternating READ(10)/H:0x3 and WRITE(16)/H:0x5, plus six latency warnings.
SCSI decoded: HBA **TIMEOUT / ABORT**, READ(10)/WRITE(16). No sense key is supplied;
the decoder must not invent one.

```sh
grep -E 'failed H:0x(3|5)' var/run/log/vmkernel.log | head -4
grep 'performance has deteriorated' var/run/log/vmkernel.log
grep -A2 'vmhba2' commands/esxcli_storage_core_path_list.txt
```

## E3 — Thin LUN out of space

Ticket: “several VMs paused”. Incident: 2026-12-01T14:05:00Z.
Expected first: `esx.scsi_sense`. Faults: `var/run/log/vmkernel.log` and
`vmfs/volumes/DS-PROD-02/vm01/vmware.log`. There are 60 write failures and three
VM-pause messages. SCSI decoded: **DATA PROTECT / Space allocation failed write
protect (thin LUN out of space)**. The filesystem snapshot still has logical free
space: thin backing allocation can fail despite apparent guest/datastore headroom.

```sh
grep 'Valid sense data: 0x7 0x27 0x7' var/run/log/vmkernel.log | head -3
grep 'VM paused' vmfs/volumes/DS-PROD-02/vm01/vmware.log
grep 'DS-PROD-02' commands/esxcli_storage_filesystem_list.txt
```

## E4 — PSOD with harmless ATA noise

Ticket: “host rebooted unexpectedly at 03:12”. Incident: **2026-12-01T03:12:00Z**.
Expected first: `esx.psod`. Faults: `var/run/log/vmkernel.log` and
`var/run/log/vmkwarning.log`. SCSI decoded for background noise: ATA PASS-THROUGH(16),
**ILLEGAL REQUEST / Invalid command operation code**, **Usually harmless**, with
`benign=true`. Those repeated lines must not outrank the incident PSOD.

```sh
grep '@BlueScreen' var/run/log/vmkernel.log var/run/log/vmkwarning.log
grep -c 'Valid sense data: 0x5 0x20 0x0' var/run/log/vmkernel.log
grep 'startup complete after reboot' var/run/log/hostd.log
```

## E5 — Unknown vendor code

Ticket: “array alerts, datastore errors”. Incident: 2026-12-01T14:05:00Z.
Expected first: `esx.scsi_sense`. Fault: `var/run/log/vmkernel.log`, 60 write failures.
SCSI decoded: **VENDOR SPECIFIC / Vendor or uncommon code (ASC 0xee ASCQ 0x9):
check the array vendor docs**. No specific vendor meaning is assumed.

```sh
grep -c 'Valid sense data: 0x9 0xee 0x9' var/run/log/vmkernel.log
grep 'Valid sense data: 0x9 0xee 0x9' var/run/log/vmkernel.log | head -3
grep -A6 'naa.600a0b80001234560000000000000001' commands/esxcli_storage_core_device_list.txt
```

## V1 — Expired Machine SSL

Ticket: “vSphere Client shows 503 since this morning”. Incident: 2026-12-01T14:05:00Z.
Expected first: `cert.expired` and/or `vc.cert_expired_svc`. Faults:
`etc/ssl/machine.crt`, `commands/vecs-cli_entry_list_text.txt`,
`var/log/vmware/vpxd/vpxd.log`, `var/log/vmware/vmon/vmon.log`, and
`var/log/vmware/envoy/envoy.log`. Machine SSL expired exactly two days earlier;
vpxd refuses initialization, vmon reports failed start, envoy returns 503.
SCSI decoded: not applicable; no SCSI lines.

```sh
openssl x509 -in etc/ssl/machine.crt -noout -dates -ext subjectAltName
grep -E 'expired|failed to start' var/log/vmware/vpxd/vpxd.log var/log/vmware/vmon/vmon.log
grep -E '503|no healthy upstream' var/log/vmware/envoy/envoy.log
```

## V2 — STS signing certificate expiring

Ticket: “routine health check before change freeze”. Incident: 2026-12-01T14:05:00Z.
Expected first: `cert.expiring`. Faults: `etc/ssl/sts.pem` and
`commands/vecs-cli_entry_list_text.txt`. STS signing expires exactly 20 days later;
Machine SSL has 400 days left; all services are healthy.
SCSI decoded: not applicable; no SCSI lines.

```sh
openssl x509 -in etc/ssl/sts.pem -noout -subject -dates
grep -A5 'Alias : sts.pem' commands/vecs-cli_entry_list_text.txt
grep 'Running:' commands/service-control_status.txt
```

## V3 — PNID missing from Machine SSL SAN

Ticket: “hosts disconnect after vCenter certificate replacement”.
Incident: 2026-12-01T14:05:00Z. Expected first: `cert.pnid_missing`.
Faults: `etc/hostname`, `etc/ssl/machine.crt`,
`commands/vecs-cli_entry_list_text.txt`, and `var/log/vmware/vpxd/vpxd.log`.
PNID is `vc01.corp.example.test`, but Machine SSL SAN contains only
`vc01.lab.example.test`. Certificates have 400 days left.
SCSI decoded: not applicable; no SCSI lines.

```sh
grep '^vc01.corp.example.test$' etc/hostname
openssl x509 -in etc/ssl/machine.crt -noout -subject -ext subjectAltName
grep -E 'verify failed|disconnected' var/log/vmware/vpxd/vpxd.log
```

## H1 — Healthy vCenter

Ticket: “general check”. Incident: 2026-12-01T14:05:00Z. Expected first: **none**.
There are no fault files, cert/SCSI findings, or SCSI lines. Machine SSL SAN
matches PNID; both certificates have 400 days left. The four-day-old task warning
is outside the incident window. SCSI decoded: not applicable.

```sh
openssl x509 -in etc/ssl/machine.crt -noout -dates -ext subjectAltName
openssl x509 -in etc/ssl/sts.pem -noout -dates
grep -R -E 'ScsiDeviceIO|Valid sense data' var/log/vmware
```

The final H1 grep should have no matches (exit status 1).

## Observed ranking failures and proposed minimal fixes

The original cases and expected assertions remain intact. No `lvx/` source was
changed. See `validation/case-results.json` and the exported per-case analyses.

| Case | Expected first | Actual first | Scores |
| --- | --- | --- | --- |
| E3 | `esx.scsi_sense` | `esx.datastore_full` | symptom 83.4; SCSI cause 62.0 |
| V3 | `cert.pnid_missing` | `vc.host_disc` | disconnect 84.2; generic certificate warning 80.2; specific SAN finding 63 |

E3: propose a narrow causal promotion in `lvx/analyzer.py`'s `_link_symptoms`:
when decoded SCSI sense is exactly DATA PROTECT / ASC 0x27 / ASCQ 0x7 and precedes
the datastore-full finding near the incident, rank that specific SCSI cause just
above the pause/full symptom. Reuse the existing `root_of` mechanism. Avoid a
blanket promotion of all SCSI codes over every datastore-full event.

V3: propose including the confirmed `cert.pnid_missing` snapshot in causal
ordering. When accompanied by incident-window certificate verification and
host-disconnect warnings, rank it just above those symptoms. The current
`_link_symptoms` logic handles only rule findings, excluding certificate snapshots.
Keep the mismatch diagnostic specific rather than globally raising all certificates.

The complete suite run and platform limitations are recorded in `VALIDATION.md`.
