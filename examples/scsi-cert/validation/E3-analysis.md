# Log analysis report

- **Bundle:** E3-thin-lun-full.tgz  (esxi)
- **Customer issue:** several VMs paused
- **Incident time:** 2026-12-01T14:05:00Z (user)
- **Analysis window:** 2026-11-30T14:05:00Z -> 2026-12-01T17:05:00Z  (-24.0h / +3.0h)

**Noise removed:** scanned 905 lines in 8 files; 903 were inside the window, 0 outside it (0 error-level lines ignored as out-of-window).

## Ranked findings

### 1. Datastore full: VM cannot write / snapshots exhausted space  `score 83.4 · high · high`
- 3 occurrences, first 2026-12-01T14:05:15Z, last 2026-12-01T14:05:35Z
- **Reviewer verdict:** not reviewed yet
- **Next step:** A datastore ran out of free space (often from snapshot delta disks), stopping VMs. Free or extend the datastore first, then consolidate/delete snapshots; do not power on until there is headroom.
- KB search phrase: `VM stopped There is no more space for virtual disk snapshots datastore full`

  `vmfs/volumes/DS-PROD-02/vm01/vmware.log:121`
  ```
  2026-12-01T14:05:15.000Z warning vmx[2100] DISKLIB: There is no more space for virtual disk vm01.vmdk on datastore DS-PROD-02; VM paused pending allocation
  ```

  `vmfs/volumes/DS-PROD-02/vm01/vmware.log:122`
  ```
  2026-12-01T14:05:25.000Z warning vmx[2100] DISKLIB: There is no more space for virtual disk vm01.vmdk on datastore DS-PROD-02; VM paused pending allocation
  ```

  `vmfs/volumes/DS-PROD-02/vm01/vmware.log:123`
  ```
  2026-12-01T14:05:35.000Z warning vmx[2100] DISKLIB: There is no more space for virtual disk vm01.vmdk on datastore DS-PROD-02; VM paused pending allocation
  ```

- **Broadcom KB research** (Matched from the LogLens KB library and anonymised resolved-case templates (research snapshot 2026-10-09, not a live search).)
  - **Resolved-case template CT-20: Production VM down: three snapshots filled the datastore** _(from a resolved support case, anonymised)_: 
    - Cause: Snapshot delta disks grew until the datastore was full (stated in the case description).
    - Resolution: not captured in the research summary - open the article.
    - Note: The report is an opening snapshot with no documented resolution; the datastore-full KB research block gives the generic guidance.
  - **Datastore full: VM stops with "no more space for virtual disk"** _(related, matched by rule only)_: [KB 318352](https://knowledge.broadcom.com/external/article/318352) Virtual machine stop running with error "There is no more space for virtual disk"; [KB 318518](https://knowledge.broadcom.com/external/article/318518) Storage vMotion and VM power on fails with error "No space left on device" on VMFS6 datastore
    - Resolution: not captured in the research summary - open the article.

### 2. Storage: SCSI command failures (sense data)  `score 62.0 · medium · high`
- 60 occurrences, first 2026-12-01T14:05:00Z, last 2026-12-01T14:13:51Z
- **Reviewer verdict:** not reviewed yet
- **Next step:** Array/HBA returned SCSI errors. See the SCSI decoded lines below (H:/D:/P:, sense key, ASC/ASCQ, command), confirm against the array vendor docs, and engage the storage vendor for MEDIUM/HARDWARE errors.
- **SCSI decoded:** `H:0x0 D:0x2 P:0x0` - WRITE(10) command to naa.600a0b80001234560000000000000001 failed: device says CHECK CONDITION; DATA PROTECT / Space allocation failed write protect (thin LUN out of space).
- KB search phrase: `ESXi ScsiDeviceIO failed H D P sense data decode`

  `var/run/log/vmkernel.log:61`
  ```
  2026-12-01T14:05:00.000Z cpu6:2097181)WARNING: ScsiDeviceIO: 4325: Cmd(0x45d800) 0x2a, CmdSN 0x1 from world 2100 to dev "naa.600a0b80001234560000000000000001" failed H:0x0 D:0x2 P:0x0 Valid sense data: 0x7 0x27 0x7.
  ```

  `var/run/log/vmkernel.log:63`
  ```
  2026-12-01T14:05:09.000Z cpu6:2097181)WARNING: ScsiDeviceIO: 4325: Cmd(0x45d801) 0x2a, CmdSN 0x2 from world 2100 to dev "naa.600a0b80001234560000000000000001" failed H:0x0 D:0x2 P:0x0 Valid sense data: 0x7 0x27 0x7.
  ```

  `var/run/log/vmkernel.log:64`
  ```
  2026-12-01T14:05:18.000Z cpu6:2097181)WARNING: ScsiDeviceIO: 4325: Cmd(0x45d802) 0x2a, CmdSN 0x3 from world 2100 to dev "naa.600a0b80001234560000000000000001" failed H:0x0 D:0x2 P:0x0 Valid sense data: 0x7 0x27 0x7.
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
- 2026-12-01T14:05:15Z - Datastore full: VM cannot write / snapshots exhausted space

## Action plan and drafts

**Confidence:** medium

### Safe checks (READ-ONLY)
- do not power on until there is headroom. _(Datastore full: VM cannot write / snapshots exhausted space)_
- See the SCSI decoded lines below (H:/D:/P:, sense key, ASC/ASCQ, command), confirm against the array vendor docs, and engage the storage vendor for MEDIUM/HARDWARE errors. _(Storage: SCSI command failures (sense data))_
- esxcli system version get   (exact ESXi build) _(General)_
- vmkchdev -l | head; esxcli storage core path list   (paths and state) _(General)_
- less /var/run/log/vmkernel.log   (correlate the cited lines by timestamp) _(General)_

### Risky / disruptive steps - APPROVAL REQUIRED
- **RISKY:** Free or extend the datastore first, then consolidate/delete snapshots; _(Datastore full: VM cannot write / snapshots exhausted space)_

### Rollback plan
- Capture current state first: configuration export / snapshot of the appliance, service status, and the exact command history.
- Write down the restore step, the owner, the success criterion and an abort threshold BEFORE changing anything.
- Prefer a maintenance window; for ESXi/XCP-ng hosts evacuate VMs first; for vCenter take a VM snapshot or file-based backup.

### KB applicability gate
Product(s): esxi; version/build: unknown. Validate both against each KB before applying it.

### Missing evidence
- Exact product, version and build (KBs are build-specific)
- 1 file(s) were skipped (see Run info) - check they do not hold the evidence

### Customer-ready draft
```
Hello,

We analysed the supplied logs for the window 2026-11-30T14:05:00Z to 2026-12-01T17:05:00Z. Evidence points to: Datastore full: VM cannot write / snapshots exhausted space; Storage: SCSI command failures (sense data). This is a hypothesis; root cause is not yet confirmed. The earliest related event is at 2026-12-01T14:05:15Z UTC. We recommend the read-only checks below before any change; no change has been made to your environment.

Regards,
[Support engineer]
```

### Internal note
Observed: 2 finding(s), top = Datastore full: VM cannot write / snapshots exhausted space (score 83.4). Inferred: Evidence points to: Datastore full: VM cannot write / snapshots exhausted space; Storage: SCSI command failures (sense data). This is a hypothesis; root cause is not yet confirmed. Unverified: Exact product, version and build (KBs are build-specific); 1 file(s) were skipped (see Run info) - check they do not hold the evidence. KB applicability: product/version unknown - verify before citing.

---
_KB research is matched from the LogLens KB library, a dated snapshot of Broadcom knowledge-base research (summaries, not article text; not a live search). Open each article and confirm it applies to your exact build before acting._
