# Log analysis report

- **Bundle:** E2-hba-timeouts.tgz  (esxi)
- **Customer issue:** storage very slow, VMs freezing
- **Incident time:** 2026-12-01T14:05:00Z (user)
- **Analysis window:** 2026-11-30T14:05:00Z -> 2026-12-01T17:05:00Z  (-24.0h / +3.0h)

**Noise removed:** scanned 908 lines in 8 files; 906 were inside the window, 0 outside it (0 error-level lines ignored as out-of-window).

## Ranked findings

### 1. Storage: SCSI command failures (sense data)  `score 91.0 · high · high`
- 60 occurrences, first 2026-12-01T14:05:00Z, last 2026-12-01T14:13:51Z
- **Reviewer verdict:** not reviewed yet
- **Next step:** Array/HBA returned SCSI errors. See the SCSI decoded lines below (H:/D:/P:, sense key, ASC/ASCQ, command), confirm against the array vendor docs, and engage the storage vendor for MEDIUM/HARDWARE errors.
- **SCSI decoded:** `H:0x3 D:0x0 P:0x0` - READ(10) command to naa.600a0b80001234560000000000000001 failed: HBA says TIMEOUT (The command timed out at the HBA. Look for latency, congestion or a slow array).
- **SCSI decoded:** `H:0x5 D:0x0 P:0x0` - WRITE(16) command to naa.600a0b80001234560000000000000001 failed: HBA says ABORT (The command was aborted, usually after a timeout. Check array latency and HBA firmware/driver).
- KB search phrase: `ESXi ScsiDeviceIO failed H D P sense data decode`

  `var/run/log/vmkernel.log:61`
  ```
  2026-12-01T14:05:00.000Z cpu6:2097181)WARNING: ScsiDeviceIO: 4325: Cmd(0x45d800) 0x28, CmdSN 0x1 from world 2100 to dev "naa.600a0b80001234560000000000000001" failed H:0x3 D:0x0 P:0x0
  ```

  `var/run/log/vmkernel.log:64`
  ```
  2026-12-01T14:05:09.000Z cpu6:2097181)WARNING: ScsiDeviceIO: 4325: Cmd(0x45d801) 0x8a, CmdSN 0x2 from world 2100 to dev "naa.600a0b80001234560000000000000001" failed H:0x5 D:0x0 P:0x0
  ```

  `var/run/log/vmkernel.log:65`
  ```
  2026-12-01T14:05:18.000Z cpu6:2097181)WARNING: ScsiDeviceIO: 4325: Cmd(0x45d802) 0x28, CmdSN 0x3 from world 2100 to dev "naa.600a0b80001234560000000000000001" failed H:0x3 D:0x0 P:0x0
  ```

- **Broadcom KB research** (Matched from the LogLens KB library (research snapshot 2026-10-09, not a live search).)
  - **Interpreting SCSI sense codes (H:/D:/P: and sense triplets)** _(related, matched by rule only)_: [KB 337796](https://knowledge.broadcom.com/external/article/337796) Interpreting SCSI sense codes in VMware ESXi; [KB 413628](https://knowledge.broadcom.com/external/article/413628) Frequent ScsiDeviceIO failed logs on vmkernel logs of ESXi
    - Cause: H: = host status (0x1 lost connection to LUN, 0x5 reset, 0x8 HBA driver aborted I/O); D:0x2 = CHECK CONDITION; "Valid sense data" is sense key / ASC / ASCQ.
    - Resolution:
      1. Decode the triplet against the T10 SCSI standard; 0x4 0x44 0x0 is a hardware error (internal target failure) - involve the storage vendor.
      2. 0x5 0x20 0x0 (invalid command opcode) can be informational from the SAN, per Broadcom.
      3. 0x5 0x25 0x0 (logical unit not supported) means PDL.

### 2. Storage: device I/O latency deteriorated  `score 86.0 · high · high`
- 6 occurrences, first 2026-12-01T14:05:05Z, last 2026-12-01T14:11:20Z
- **Reviewer verdict:** not reviewed yet
- **Next step:** Device latency spiked. Correlate with array performance, queue depth, path failover and VM workload at the same time.
- KB search phrase: `ESXi performance has deteriorated I/O latency increased`

  `var/run/log/vmkernel.log:63`
  ```
  2026-12-01T14:05:05.000Z cpu2:2097180)WARNING: ScsiDeviceIO: 1513: Device naa.600a0b80001234560000000000000001 performance has deteriorated. I/O latency increased from average value of 200 microseconds to 24000
  ```

  `var/run/log/vmkernel.log:73`
  ```
  2026-12-01T14:06:20.000Z cpu2:2097180)WARNING: ScsiDeviceIO: 1513: Device naa.600a0b80001234560000000000000001 performance has deteriorated. I/O latency increased from average value of 200 microseconds to 24000
  ```

  `var/run/log/vmkernel.log:84`
  ```
  2026-12-01T14:07:35.000Z cpu2:2097180)WARNING: ScsiDeviceIO: 1513: Device naa.600a0b80001234560000000000000001 performance has deteriorated. I/O latency increased from average value of 200 microseconds to 24000
  ```

- **Broadcom KB research** (Matched from the LogLens KB library and anonymised resolved-case templates (research snapshot 2026-10-09, not a live search).)
  - **Resolved-case template CT-17: UNMAP (SCSI 0x42) failure storm, high latency and historical host crashes** _(from a resolved support case, anonymised)_: 
    - Cause: Working theory in the case: a storage-driven UNMAP (opcode 0x42) failure storm causes task-management stalls and host instability. Supporting evidence from earlier cases: thousands of 0x42 failures against specific naa devices, high LUN latency warnings, non-zero FC CRC counters, datastores above 85% full and failed VAAI commands.
    - Resolution:
      1. Throttle VMFS-6 space reclamation (reduce the rate / schedule it off-peak) on the affected datastores.
      2. Engage the array vendor with the naa device list and failure windows to investigate UNMAP handling/latency.
      3. Keep datastore capacity below about 85% full.
      4. Check HBA driver/firmware parity against the VMware Compatibility Guide and review FC CRC counters.
      5. The case was moved to the Storage team to validate the UNMAP signature.
    - Note: The case cited no KB. The KB library lists researched articles on UNMAP device-busy and array limits (not from the case). Log lines are typical, not from the case.
  - **Device latency "performance has deteriorated"** _(related, matched by rule only)_: [KB 318927](https://knowledge.broadcom.com/external/article/318927) ESXi device latency with "performance has deteriorated" messages in ESXi host logs; [KB 394192](https://knowledge.broadcom.com/external/article/394192) High VM I/O workload and IOPS latency validation on ESXi hosts; [KB 392787](https://knowledge.broadcom.com/external/article/392787) The ESXi host experiencing latency and intermittent APDs on NFS datastores
    - Cause: ESXi only reports the latency (DAVG in esxtop); typical causes are target changes, disk/media failure, device overload, failover, or scheduled backups/replication.
    - Resolution:
      1. Use esxtop (DAVG vs KAVG) to see whether the delay is on the device or in the host.
      2. Check the longer the gap between "deteriorated" and "improved" entries, the larger the VM impact.
      3. If sustained, check array logs and engage the storage vendor; if it lines up with scheduled jobs, reschedule that load.

## Event sequence (first seen)
- 2026-12-01T14:05:00Z - Storage: SCSI command failures (sense data)
- 2026-12-01T14:05:05Z - Storage: device I/O latency deteriorated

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

We analysed the supplied logs for the window 2026-11-30T14:05:00Z to 2026-12-01T17:05:00Z. Evidence points to: Storage: SCSI command failures (sense data); Storage: device I/O latency deteriorated. This is a hypothesis; root cause is not yet confirmed. The earliest related event is at 2026-12-01T14:05:00Z UTC. We recommend the read-only checks below before any change; no change has been made to your environment.

Regards,
[Support engineer]
```

### Internal note
Observed: 2 finding(s), top = Storage: SCSI command failures (sense data) (score 91.0). Inferred: Evidence points to: Storage: SCSI command failures (sense data); Storage: device I/O latency deteriorated. This is a hypothesis; root cause is not yet confirmed. Unverified: Exact product, version and build (KBs are build-specific); 1 file(s) were skipped (see Run info) - check they do not hold the evidence. KB applicability: product/version unknown - verify before citing.

---
_KB research is matched from the LogLens KB library, a dated snapshot of Broadcom knowledge-base research (summaries, not article text; not a live search). Open each article and confirm it applies to your exact build before acting._
