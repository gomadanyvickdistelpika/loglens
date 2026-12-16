# Log analysis report

- **Bundle:** V1-machine-ssl-expired.tgz  (vcenter)
- **Customer issue:** vSphere Client shows 503 since this morning
- **Incident time:** 2026-12-01T14:05:00Z (user)
- **Analysis window:** 2026-11-30T14:05:00Z -> 2026-12-01T17:05:00Z  (-24.0h / +3.0h)

**Noise removed:** scanned 605 lines in 6 files; 603 were inside the window, 0 outside it (0 error-level lines ignored as out-of-window).

## Ranked findings

### 1. vCenter services down because a required certificate expired  `score 87.7 · high · critical`
- 1 occurrences, first 2026-12-01T14:05:00Z, last 2026-12-01T14:05:00Z
- **Reviewer verdict:** not reviewed yet
- _Earlier warning that likely explains:_ vCenter: HTTP 503 / no healthy upstream
- **Next step:** vpxd/vpxd-svcs and the reverse proxy fail at service start (or after a reboot) when Machine SSL or another VECS certificate is expired. Check expiry with vecs-cli / the vCert tool, renew (Certificate Manager/vCert), verify NTP and reverse DNS, then restart all services.
- KB search phrase: `vCenter 503 services fail to start expired certificate vecs-cli vCert`

  `var/log/vmware/vpxd/vpxd.log:121`
  ```
  2026-12-01T14:05:00.000Z error vpxd[2100] [Originator@6876 sub=SSL] Machine SSL certificate has expired; refusing service initialization
  ```

- **Broadcom KB research** (Matched from the LogLens KB library and anonymised resolved-case templates (research snapshot 2026-10-09, not a live search).)
  - **Scenario template CT-46: vCenter not accessible (503) after a reboot because a certificate expired** _(synthetic scenario - not a resolved case)_: [KB 344201](https://knowledge.broadcom.com/external/article/344201) Error: "no healthy upstream" or "503 Service Unavailable" when accessing vCenter Server; [KB 451480](https://knowledge.broadcom.com/external/article/451480) vCenter Server VAMI 503 Error and Service Startup Failures Due to Expired SSL Certificates on vCenter 8.0.3
    - Cause: A required VECS certificate (Machine SSL in the KB 451480 summary) expired; services refuse to start once restarted.
    - Resolution:
      1. Enable SSH from the appliance console if needed, check expiry with vecs-cli or the vCert tool, renew the expired certificate, check NTP and reverse DNS, and restart all services (service-control --stop --all && --start --all). Snapshot first.
    - Note: SYNTHETIC SCENARIO built from public Broadcom KB / community search-result summaries, not from a resolved support case; the article text was not read in full. 

### 2. vCenter: HTTP 503 / no healthy upstream  `score 86.2 · high · critical`
- 1 occurrences, first 2026-12-01T14:05:10Z, last 2026-12-01T14:05:10Z
- **Reviewer verdict:** not reviewed yet
- _Likely a downstream symptom of:_ vCenter services down because a required certificate expired
- **Next step:** The reverse proxy has no healthy backend. Check which service is down (service-control --status --all), vpxd/vsphere-ui, disk space and certificates.
- KB search phrase: `vCenter no healthy upstream 503`

  `var/log/vmware/envoy/envoy.log:121`
  ```
  2026-12-01T14:05:10.000Z error envoy[2100] HTTP 503 Service Unavailable: no healthy upstream
  ```

- **Broadcom KB research** (Matched from the LogLens KB library and anonymised resolved-case templates (research snapshot 2026-10-09, not a live search).)
  - **Scenario template CT-46: vCenter not accessible (503) after a reboot because a certificate expired** _(synthetic scenario - not a resolved case)_: [KB 344201](https://knowledge.broadcom.com/external/article/344201) Error: "no healthy upstream" or "503 Service Unavailable" when accessing vCenter Server; [KB 451480](https://knowledge.broadcom.com/external/article/451480) vCenter Server VAMI 503 Error and Service Startup Failures Due to Expired SSL Certificates on vCenter 8.0.3
    - Cause: A required VECS certificate (Machine SSL in the KB 451480 summary) expired; services refuse to start once restarted.
    - Resolution:
      1. Enable SSH from the appliance console if needed, check expiry with vecs-cli or the vCert tool, renew the expired certificate, check NTP and reverse DNS, and restart all services (service-control --stop --all && --start --all). Snapshot first.
    - Note: SYNTHETIC SCENARIO built from public Broadcom KB / community search-result summaries, not from a resolved support case; the article text was not read in full. 
  - **"No healthy upstream" / 503 - find the real cause** _(related, matched by rule only)_: [KB 344201](https://knowledge.broadcom.com/external/article/344201) Error: "no healthy upstream" or "503 Service Unavailable" when accessing vCenter Server; [KB 405611](https://knowledge.broadcom.com/external/article/405611) "No Healthy Upstream" Error When Accessing vSphere Client in vCenter Server Due to Datastore Space Constraints; [KB 416676](https://knowledge.broadcom.com/external/article/416676) vCenter UI shows error "No healthy upstream", due to memory contention; [KB 407484](https://knowledge.broadcom.com/external/article/407484) vCenter Server UI displays "no healthy upstream" due to vpxd service failing to start
    - Cause: A generic symptom - the reverse proxy has no healthy backend. Broadcom documents several distinct causes.
    - Resolution:
      1. Check vmon/vpxd/sps service status and certificate expiry first.
      2. Expired Machine SSL / STS / Solution User certificates: replace with vCert, restart services.
      3. Host memory exhausted where vCenter runs: free memory or migrate workloads, then restart.
      4. Full datastore / Photon file-system damage (emergency mode): expand datastore, run fsck.
      5. Bad /etc/hosts: re-enter hostname/IP with vami_config_net. Duplicate "useSSL" in vpxd.cfg: remove duplicate. Stale STS_INTERNAL_SSL_CERT store: remove from VECS.
      6. If it persists collect a vc-support bundle and contact Broadcom Support.

### 3. vCenter: service failed to start / exited  `score 76.2 · high · high`
- 1 occurrences, first 2026-12-01T14:05:05Z, last 2026-12-01T14:05:05Z
- **Reviewer verdict:** not reviewed yet
- _Likely a downstream symptom of:_ vCenter services down because a required certificate expired
- **Next step:** A vCenter service is flapping or down. Run service-control --status --all and review the service-specific log.
- KB search phrase: `vCenter service fails to start vmon`

  `var/log/vmware/vmon/vmon.log:121`
  ```
  2026-12-01T14:05:05.000Z error vmon[2100] Service vmware-vpxd failed to start
  ```

- **Broadcom KB research** (Matched from the LogLens KB library and anonymised resolved-case templates (research snapshot 2026-10-09, not a live search).)
  - **Resolved-case template CT-05: vSphere Client will not start after reboot: root filesystem 100% full** _(from a resolved support case, anonymised)_: [KB 83070](https://knowledge.broadcom.com/external/article/83070) How to clear space on VCSA /storage/log; [KB 316602](https://knowledge.broadcom.com/external/article/316602) Increasing the disk space for the vCenter Server Appliance; [KB 82483](https://knowledge.broadcom.com/external/article/82483) Broadcom KB 82483 (cited in the resolved case); [KB 85468](https://knowledge.broadcom.com/external/article/85468) Broadcom KB 85468 (cited in the resolved case)
    - Cause: The appliance root logical volume (/dev/mapper/vg_root_0-lv_root_0, 48 GB) reached 100%, so services could not create temporary/PID/log files and failed to start (install.ciscommon.service.failstart).
    - Resolution:
      1. Confirm with df -h / lsblk that the root LV is full.
      2. Grow the VM virtual disk (here 48 GB -> 100 GB) in the ESXi/vSphere UI and reboot the appliance.
      3. Verify service-control --status shows vsphere-ui, vpxd and dependents RUNNING and that / is back to roughly 60%.
      4. Follow-up: extend the logical volume and filesystem (lvextend + resize2fs, or xfs_growfs for XFS) once the storage team enlarges the underlying disk.
      5. Prevent recurrence: log rotation/retention for the VCSA and monitoring/alerting on / and /storage/log usage.
    - Note: The service-control errors in the case were console output; they are shown here as vmon log lines (synthetic).
  - **vCenter services fail to start (vpxd / vmon)** _(related, matched by rule only)_: [KB 345089](https://knowledge.broadcom.com/external/article/345089) vCenter server service (vpxd) fails to start after reboot; [KB 434860](https://knowledge.broadcom.com/external/article/434860) vCenter Server vpxd fails to start after a reboot, patching, or certificate renewal; [KB 377224](https://knowledge.broadcom.com/external/article/377224) VPXD services fails to start and you see error "service vpxd not found"; [KB 410324](https://knowledge.broadcom.com/external/article/410324) vCenter server services fail to start, vpxd-svcs operation timed out.
    - Cause: Several causes; "service-control --start --all" often reports a vpxd timeout while the real error is in vmon.log.
    - Resolution:
      1. Read /var/log/vmware/vmon/vmon.log for the first error, then vpxd.log.
      2. Duplicate useSSL or malformed XML in /etc/vmware-vpx/vpxd.cfg: back up, fix, restart. Malformed vpxd.json ("service vpxd not found"): restore from a healthy node of the same version.
      3. Expired certificate in the Machine SSL chain: replace it, restart services.
      4. After a failed repoint / missing registrations: lsdoctor.py -r then restart.
      5. VCHA leftovers: set /storage/vmware-vmon/defaultStartProfile to ALL.
      6. Snapshot before editing any config.

### 4. Certificate already expired at the incident time: vc01.corp.example.test (-2d)  `score 73 · high · critical`
- 2 occurrences, first snapshot (no timestamp), last snapshot (no timestamp)
- **Reviewer verdict:** not reviewed yet
- **Next step:** An expired certificate (Machine SSL, solution user, STS signing, ESXi host or a trusted root) breaks logins, vpxd/vsphere-ui start and host connections. Confirm on the live system (for-loop over vecs-cli entry list, or openssl x509 -enddate), then renew with Certificate Manager or Broadcom's vCert tool after a snapshot/backup of every vCenter in the SSO domain.
- KB search phrase: `vCenter expired certificate vecs-cli vCert replace`

  `commands/vecs-cli_entry_list_text.txt:1`
  ```
  vc01.corp.example.test | issuer ? | expires 2026-11-29T14:05:00Z (-2 days) | SAN: vc01.corp.example.test
  ```

  `etc/ssl/machine.crt:1`
  ```
  vc01.corp.example.test | issuer vc01.corp.example.test | expires 2026-11-29T14:05:00Z (-2 days) | SAN: vc01.corp.example.test
  ```

- **Broadcom KB research** (Matched from the LogLens KB library and anonymised resolved-case templates (research snapshot 2026-10-09, not a live search).)
  - **Scenario template CT-46: vCenter not accessible (503) after a reboot because a certificate expired** _(synthetic scenario - not a resolved case)_: [KB 344201](https://knowledge.broadcom.com/external/article/344201) Error: "no healthy upstream" or "503 Service Unavailable" when accessing vCenter Server; [KB 451480](https://knowledge.broadcom.com/external/article/451480) vCenter Server VAMI 503 Error and Service Startup Failures Due to Expired SSL Certificates on vCenter 8.0.3
    - Cause: A required VECS certificate (Machine SSL in the KB 451480 summary) expired; services refuse to start once restarted.
    - Resolution:
      1. Enable SSH from the appliance console if needed, check expiry with vecs-cli or the vCert tool, renew the expired certificate, check NTP and reverse DNS, and restart all services (service-control --stop --all && --start --all). Snapshot first.
    - Note: SYNTHETIC SCENARIO built from public Broadcom KB / community search-result summaries, not from a resolved support case; the article text was not read in full. 

### 5. Certificate: expired / untrusted / handshake failure  `score 51.2 · medium · high`
- 1 occurrences, first 2026-12-01T14:05:00Z, last 2026-12-01T14:05:00Z
- **Reviewer verdict:** not reviewed yet
- **Next step:** TLS trust/validity issue. Check certificate expiry (vecs-cli / openssl) and the trust chain, and that time is correct.
- KB search phrase: `vCenter certificate expired ssl handshake failed`

  `var/log/vmware/vpxd/vpxd.log:121`
  ```
  2026-12-01T14:05:00.000Z error vpxd[2100] [Originator@6876 sub=SSL] Machine SSL certificate has expired; refusing service initialization
  ```

- **Broadcom KB research** (Matched from the LogLens KB library and anonymised resolved-case templates (research snapshot 2026-10-09, not a live search).)
  - **Resolved-case template CT-03: vCenter VMCA root certificate expiry warning (no log evidence in the case)** _(from a resolved support case, anonymised)_: 
    - Resolution: not captured in the research summary - open the article.
    - Note: The case report is only the opening request: no log excerpts and no documented resolution. Kept as a symptom template; see the KB research block for expired-certificate guidance.
  - **Resolved-case template CT-04: Expired issuing certificate in the VECS machine certificate store** _(from a resolved support case, anonymised)_: [KB 344201](https://knowledge.broadcom.com/external/article/344201) Error: "no healthy upstream" or "503 Service Unavailable" when accessing vCenter Server (verify and resolve expired certificates); [KB 326288](https://knowledge.broadcom.com/external/article/326288) Broadcom KB 326288 (cited in the resolved case); [KB 385107](https://knowledge.broadcom.com/external/article/385107) vCert utility for vCenter certificates
    - Cause: The active Machine SSL certificate was valid; the expired item was a stale/expired CSR alias left in the MACHINE_SSL_CERT VECS store. No STS or solution-user certificate had expired.
    - Resolution:
      1. List the VECS stores (TRUSTED_ROOTS, MACHINE_SSL_CERT) and check the STS signing certificate expiry to confirm the expired item is not in use.
      2. Take a snapshot / backup before any certificate operation.
      3. Remove the stale alias: vecs-cli entry delete --store MACHINE_SSL_CERT --alias <stale-alias>.
      4. Restart vCenter services out of hours and verify service-control --status and UI/API access.
    - Note: Evidence in the case was command output (VECS listings), not log lines, so no bundle is generated.
  - **Expired / invalid vCenter and ESXi certificates**: [KB 344201](https://knowledge.broadcom.com/external/article/344201) Error: "no healthy upstream" or "503 Service Unavailable" when accessing vCenter Server (verify and resolve expired vCenter certificates); [KB 413685](https://knowledge.broadcom.com/external/article/413685) vSphere Client reports "no healthy upstream" due to expired certificates; [KB 396907](https://knowledge.broadcom.com/external/article/396907) Machine SSL certificate replacement and auto-renewal in vCenter Server 8.x; [KB 440277](https://knowledge.broadcom.com/external/article/440277) vCenter certificate replacement fails at 85% with rollback using certificate-manager
    - Cause: MACHINE_SSL, STS or Solution User certificate (or an issuer) is past its validity.
    - Resolution:
      1. Confirm expiry: list each VECS store with vecs-cli and read the Not After dates.
      2. Replace with vCert.py (Option 3 Manage certificates > Option 1 Machine SSL, VMCA-signed) or Certificate Manager; take a snapshot first (all nodes in Enhanced Linked Mode); restart services.
      3. ESXi host cert: Configure > Certificates > Renew; for HA clusters set vpxd.certmgmt.mode=vmca.
      4. vCenter 8.0 U3h+ with vpxd.certmgmt.mode=vmca renews Machine SSL automatically 5 days before expiry.
      5. If replacement fails at 85%, check the PNID vs certificate FQDN (case-sensitive). A thumbprint mismatch with no expiry can be an SSL-inspecting firewall.

## Event sequence (first seen)
- 2026-12-01T14:05:00Z - vCenter services down because a required certificate expired
- 2026-12-01T14:05:00Z - Certificate: expired / untrusted / handshake failure
- 2026-12-01T14:05:05Z - vCenter: service failed to start / exited
- 2026-12-01T14:05:10Z - vCenter: HTTP 503 / no healthy upstream

## Action plan and drafts

**Confidence:** medium

### Safe checks (READ-ONLY)
- Check which service is down (service-control --status --all), vpxd/vsphere-ui, disk space and certificates. _(vCenter: HTTP 503 / no healthy upstream)_
- Run service-control --status --all and review the service-specific log. _(vCenter: service failed to start / exited)_
- vami_config / appliancesh: `version.get`, `service-control --status --all` _(General)_
- df -h   (every /storage/* volume) _(General)_
- Cross-check the same timestamp in vpxd.log, vmon.log and vpostgres _(General)_

### Risky / disruptive steps - APPROVAL REQUIRED
- **DISRUPTIVE:** Check expiry with vecs-cli / the vCert tool, renew (Certificate Manager/vCert), verify NTP and reverse DNS, then restart all services. _(vCenter services down because a required certificate expired)_
- **RISKY:** Check certificate expiry (vecs-cli / openssl) and the trust chain, and that time is correct. _(Certificate: expired / untrusted / handshake failure)_

### Rollback plan
- Capture current state first: configuration export / snapshot of the appliance, service status, and the exact command history.
- Write down the restore step, the owner, the success criterion and an abort threshold BEFORE changing anything.
- Prefer a maintenance window; for ESXi/XCP-ng hosts evacuate VMs first; for vCenter take a VM snapshot or file-based backup.

### KB applicability gate
Product(s): vcenter; version/build: unknown. Validate both against each KB before applying it.

### Missing evidence
- Exact product, version and build (KBs are build-specific)
- 1 file(s) were skipped (see Run info) - check they do not hold the evidence

### Customer-ready draft
```
Hello,

We analysed the supplied logs for the window 2026-11-30T14:05:00Z to 2026-12-01T17:05:00Z. Evidence points to: vCenter services down because a required certificate expired; vCenter: HTTP 503 / no healthy upstream; vCenter: service failed to start / exited. This is a hypothesis; root cause is not yet confirmed. The earliest related event is at 2026-12-01T14:05:00Z UTC. We recommend the read-only checks below before any change; no change has been made to your environment.

Regards,
[Support engineer]
```

### Internal note
Observed: 5 finding(s), top = vCenter services down because a required certificate expired (score 87.7). Inferred: Evidence points to: vCenter services down because a required certificate expired; vCenter: HTTP 503 / no healthy upstream; vCenter: service failed to start / exited. This is a hypothesis; root cause is not yet confirmed. Unverified: Exact product, version and build (KBs are build-specific); 1 file(s) were skipped (see Run info) - check they do not hold the evidence. KB applicability: product/version unknown - verify before citing.

---
_KB research is matched from the LogLens KB library, a dated snapshot of Broadcom knowledge-base research (summaries, not article text; not a live search). Open each article and confirm it applies to your exact build before acting._
