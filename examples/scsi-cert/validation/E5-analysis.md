# Log analysis report

- **Bundle:** E5-vendor-code.tgz  (esxi)
- **Customer issue:** array alerts, datastore errors
- **Incident time:** 2026-12-01T14:05:00Z (user)
- **Analysis window:** 2026-11-30T14:05:00Z -> 2026-12-01T17:05:00Z  (-24.0h / +3.0h)

**Noise removed:** scanned 902 lines in 8 files; 900 were inside the window, 0 outside it (0 error-level lines ignored as out-of-window).

## Ranked findings

### 1. Storage: SCSI command failures (sense data)  `score 87.0 · high · high`
- 60 occurrences, first 2026-12-01T14:05:00Z, last 2026-12-01T14:13:51Z
- **Reviewer verdict:** not reviewed yet
- **Next step:** Array/HBA returned SCSI errors. See the SCSI decoded lines below (H:/D:/P:, sense key, ASC/ASCQ, command), confirm against the array vendor docs, and engage the storage vendor for MEDIUM/HARDWARE errors.
- **SCSI decoded:** `H:0x0 D:0x2 P:0x0` - WRITE(10) command to naa.600a0b80001234560000000000000001 failed: device says CHECK CONDITION; VENDOR SPECIFIC / Vendor or uncommon code (ASC 0xee ASCQ 0x9): check the array vendor docs.
- KB search phrase: `ESXi ScsiDeviceIO failed H D P sense data decode`

  `var/run/log/vmkernel.log:61`
  ```
  2026-12-01T14:05:00.000Z cpu6:2097181)WARNING: ScsiDeviceIO: 4325: Cmd(0x45d800) 0x2a, CmdSN 0x1 from world 2100 to dev "naa.600a0b80001234560000000000000001" failed H:0x0 D:0x2 P:0x0 Valid sense data: 0x9 0xee 0x9.
  ```

  `var/run/log/vmkernel.log:63`
  ```
  2026-12-01T14:05:09.000Z cpu6:2097181)WARNING: ScsiDeviceIO: 4325: Cmd(0x45d801) 0x2a, CmdSN 0x2 from world 2100 to dev "naa.600a0b80001234560000000000000001" failed H:0x0 D:0x2 P:0x0 Valid sense data: 0x9 0xee 0x9.
  ```

  `var/run/log/vmkernel.log:64`
  ```
  2026-12-01T14:05:18.000Z cpu6:2097181)WARNING: ScsiDeviceIO: 4325: Cmd(0x45d802) 0x2a, CmdSN 0x3 from world 2100 to dev "naa.600a0b80001234560000000000000001" failed H:0x0 D:0x2 P:0x0 Valid sense data: 0x9 0xee 0x9.
  ```

- **Broadcom KB research** (Matched from the LogLens KB library (research snapshot 2026-10-09, not a live search).)
  - **Interpreting SCSI sense codes (H:/D:/P: and sense triplets)** _(related, matched by rule only)_: [KB 337796](https://knowledge.broadcom.com/external/article/337796) Interpreting SCSI sense codes in VMware ESXi; [KB 413628](https://knowledge.broadcom.com/external/article/413628) Frequent ScsiDeviceIO failed logs on vmkernel logs of ESXi
    - Cause: H: = host status (0x1 lost connection to LUN, 0x5 reset, 0x8 HBA driver aborted I/O); D:0x2 = CHECK CONDITION; "Valid sense data" is sense key / ASC / ASCQ.
    - Resolution:
      1. Decode the triplet against the T10 SCSI standard; 0x4 0x44 0x0 is a hardware error (internal target failure) - involve the storage vendor.
      2. 0x5 0x20 0x0 (invalid command opcode) can be informational from the SAN, per Broadcom.
      3. 0x5 0x25 0x0 (logical unit not supported) means PDL.

## Event sequence (first seen)
- 2026-12-01T14:05:00Z - Storage: SCSI command failures (sense data)

## Action plan and drafts

**Confidence:** medium

### Safe checks (READ-ONLY)
- See the SCSI decoded lines below (H:/D:/P:, sense key, ASC/ASCQ, command), confirm against the array vendor docs, and engage the storage vendor for MEDIUM/HARDWARE errors. _(Storage: SCSI command failures (sense data))_
- esxcli system version get   (exact ESXi build) _(General)_
- vmkchdev -l | head; esxcli storage core path list   (paths and state) _(General)_
- less /var/run/log/vmkernel.log   (correlate the cited lines by timestamp) _(General)_

### Risky / disruptive steps - APPROVAL REQUIRED
- none proposed

### KB applicability gate
Product(s): esxi; version/build: unknown. Validate both against each KB before applying it.

### Missing evidence
- Exact product, version and build (KBs are build-specific)
- 1 file(s) were skipped (see Run info) - check they do not hold the evidence

### Customer-ready draft
```
Hello,

We analysed the supplied logs for the window 2026-11-30T14:05:00Z to 2026-12-01T17:05:00Z. Evidence points to: Storage: SCSI command failures (sense data). This is a hypothesis; root cause is not yet confirmed. The earliest related event is at 2026-12-01T14:05:00Z UTC. We recommend the read-only checks below before any change; no change has been made to your environment.

Regards,
[Support engineer]
```

### Internal note
Observed: 1 finding(s), top = Storage: SCSI command failures (sense data) (score 87.0). Inferred: Evidence points to: Storage: SCSI command failures (sense data). This is a hypothesis; root cause is not yet confirmed. Unverified: Exact product, version and build (KBs are build-specific); 1 file(s) were skipped (see Run info) - check they do not hold the evidence. KB applicability: product/version unknown - verify before citing.

---
_KB research is matched from the LogLens KB library, a dated snapshot of Broadcom knowledge-base research (summaries, not article text; not a live search). Open each article and confirm it applies to your exact build before acting._
