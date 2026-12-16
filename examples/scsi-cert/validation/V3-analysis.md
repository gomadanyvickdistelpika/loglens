# Log analysis report

- **Bundle:** V3-pnid-san-mismatch.tgz  (vcenter)
- **Customer issue:** hosts disconnect after vCenter certificate replacement
- **Incident time:** 2026-12-01T14:05:00Z (user)
- **Analysis window:** 2026-11-30T14:05:00Z -> 2026-12-01T17:05:00Z  (-24.0h / +3.0h)

**Noise removed:** scanned 604 lines in 6 files; 602 were inside the window, 0 outside it (0 error-level lines ignored as out-of-window).

## Ranked findings

### 1. vCenter: ESXi host disconnected / not responding  `score 84.2 · high · high`
- 1 occurrences, first 2026-12-01T14:05:05Z, last 2026-12-01T14:05:05Z
- **Reviewer verdict:** not reviewed yet
- **Next step:** vCenter lost management connection to a host. Check the host-side hostd/vpxa, management network, DNS and port 443/902.
- KB search phrase: `ESXi host disconnected from vCenter not responding`

  `var/log/vmware/vpxd/vpxd.log:122`
  ```
  2026-12-01T14:05:05.000Z warning vpxd[2100] Host esx01.example.test disconnected following endpoint name verification
  ```

- **Broadcom KB research** (Matched from the LogLens KB library and anonymised resolved-case templates (research snapshot 2026-10-09, not a live search).)
  - **Resolved-case template CT-14: Hosts show Disconnected after a core network change; reconnect says "incorrect user name or password"** _(from a resolved support case, anonymised)_: [KB 314599](https://knowledge.broadcom.com/external/article/314599) Manually Removing an ESXi Host from the vCenter Server Database
    - Cause: A TLS/trust breakdown between vCenter and the hosts after the network change - not real credential failure. The "incorrect user name or password" message was misleading; the handshake was failing earlier.
    - Resolution:
      1. From the vCenter appliance shell run curl -kv https://<esxi-host-fqdn> to see whether the TLS handshake completes and which certificate is presented.
      2. Correct the network/routing/inspection change; the customer reported 95% of hosts reconnected immediately and the rest after minor tweaks - no vCenter DB work was needed.
      3. Last-resort fallback only: manually remove a stuck host from the vCenter database (coordinated, after analysis).
  - **Resolved-case template CT-15: Host intermittently Not Responding / hung; management services restart reconnects it** _(from a resolved support case, anonymised)_: [KB 317632](https://knowledge.broadcom.com/external/article/317632) Automated bundle-analysis rule: Host is disconnected from vCenter Server
    - Cause: Not established in the case reports (no log excerpts); one case was closed after the management services restart, the other after the vendor found no hardware fault.
    - Resolution:
      1. Restart the management agents (hostd, then vpxa) and confirm the host returns to Connected.
      2. Collect the host and vCenter log bundles around the event timestamp for a real root cause (storage stalls, vpxa heartbeat path, hostd memory).
    - Note: Both source cases were opening snapshots; the log lines here are typical, not from the cases.
  - **Restarting ESXi management agents** _(related, matched by rule only)_: [KB 320280](https://knowledge.broadcom.com/external/article/320280) Restarting Management Agents in ESXi; [KB 344682](https://knowledge.broadcom.com/external/article/344682) ESXi host not responding or disconnected - VMware vSphere
    - Cause: Standard first action when hostd/vpxa are hung - but check for a storage or third-party cause first or the hang returns.
    - Resolution:
      1. Restart via the Host Client (Manage > Services) or SSH: /etc/init.d/hostd restart then /etc/init.d/vpxa restart; wait 1-2 minutes, confirm the host returns to Connected.
      2. Do not use services.sh restart / the DCUI option on hosts with shared graphics (vGPU/vDGA/vSGA).
      3. Before restarting check vSAN (esxcli vsan cluster get), LACP status and NSX VIBs.
      4. If SSH is unavailable or services keep hanging, cold reboot via iLO/iDRAC (avoid force reboot on vSAN hosts if a graceful shutdown is possible).
  - **Host "Not Responding" in vCenter - heartbeat / vpxa binding** _(related, matched by rule only)_: [KB 318647](https://knowledge.broadcom.com/external/article/318647) ESXi host disconnects intermittently from vCenter Server; [KB 399108](https://knowledge.broadcom.com/external/article/399108) ESXi hosts intermittently show as "Not Responding" in vCenter Server due to vpxa heartbeat binding errors; [KB 414524](https://knowledge.broadcom.com/external/article/414524) ESXi Hosts Entering "Not Responding" State Every 60 Seconds Due to Incorrect UDP Port Configuration in vpxd.cfg; [KB 306918](https://knowledge.broadcom.com/external/article/306918) ESXi host disconnects from vCenter Server with the error: Agent can't send heartbeats because socket address structure initialization is failing
    - Cause: vCenter expects a UDP 902 heartbeat from each host (about every 10 s, 60 s window). Causes: stale management IP in the vCenter DB (vpxa bind Error 99), wrong VirtualCenterManagedIP, lost UDP 902 (firewall/ACL), wrong heartbeat port in vpxd.cfg (120 instead of 902), switch reboot, DNS failure.
    - Resolution:
      1. Wrong IP in VCDB: stop vpxd, correct the host entry in the database, start vpxd (use Broadcom guidance/support).
      2. Trace heartbeats: pktcap-uw on the host and tcpdump on vCenter to see where UDP 902 stops; check firewalls/ACLs.
      3. Check udp-port in vpxd.cfg is 902 (fix is on the vCenter side).
      4. Verify the host can resolve the vCenter name (getaddrinfo errors in vpxa logs).
      5. Last resort: remove the host from inventory and re-add it.

### 2. Certificate: expired / untrusted / handshake failure  `score 80.2 · high · high`
- 1 occurrences, first 2026-12-01T14:05:00Z, last 2026-12-01T14:05:00Z
- **Reviewer verdict:** not reviewed yet
- **Next step:** TLS trust/validity issue. Check certificate expiry (vecs-cli / openssl) and the trust chain, and that time is correct.
- KB search phrase: `vCenter certificate expired ssl handshake failed`

  `var/log/vmware/vpxd/vpxd.log:121`
  ```
  2026-12-01T14:05:00.000Z warning vpxd[2100] [Originator@6876 sub=SSL] SSL certificate verify failed: PNID vc01.corp.example.test absent from SAN vc01.lab.example.test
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

### 3. Hostname (PNID) vc01.corp.example.test not in the certificate SAN: vc01.corp.example.test  `score 63 · high · high`
- 2 occurrences, first snapshot (no timestamp), last snapshot (no timestamp)
- **Reviewer verdict:** not reviewed yet
- **Next step:** The system hostname (PNID) is missing from the Subject Alternative Name. Clients, ESXi hosts and upgrades reject such certificates. Re-issue the Machine SSL certificate with the FQDN in the SAN. Hostname read from the bundle (etc/hostname): verify the real PNID on the appliance first.
- KB search phrase: `vCenter Machine SSL certificate PNID not in SAN`

  `commands/vecs-cli_entry_list_text.txt:1`
  ```
  vc01.corp.example.test | issuer ? | expires 2028-01-05T14:05:00Z (400 days) | SAN: vc01.lab.example.test
  ```

  `etc/ssl/machine.crt:1`
  ```
  vc01.corp.example.test | issuer vc01.corp.example.test | expires 2028-01-05T14:05:00Z (400 days) | SAN: vc01.lab.example.test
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
- 2026-12-01T14:05:00Z - Certificate: expired / untrusted / handshake failure
- 2026-12-01T14:05:05Z - vCenter: ESXi host disconnected / not responding

## Action plan and drafts

**Confidence:** medium

### Safe checks (READ-ONLY)
- Check the host-side hostd/vpxa, management network, DNS and port 443/902. _(vCenter: ESXi host disconnected / not responding)_
- vami_config / appliancesh: `version.get`, `service-control --status --all` _(General)_
- df -h   (every /storage/* volume) _(General)_
- Cross-check the same timestamp in vpxd.log, vmon.log and vpostgres _(General)_

### Risky / disruptive steps - APPROVAL REQUIRED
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

We analysed the supplied logs for the window 2026-11-30T14:05:00Z to 2026-12-01T17:05:00Z. Evidence points to: vCenter: ESXi host disconnected / not responding; Certificate: expired / untrusted / handshake failure. This is a hypothesis; root cause is not yet confirmed. The earliest related event is at 2026-12-01T14:05:05Z UTC. We recommend the read-only checks below before any change; no change has been made to your environment.

Regards,
[Support engineer]
```

### Internal note
Observed: 3 finding(s), top = vCenter: ESXi host disconnected / not responding (score 84.2). Inferred: Evidence points to: vCenter: ESXi host disconnected / not responding; Certificate: expired / untrusted / handshake failure. This is a hypothesis; root cause is not yet confirmed. Unverified: Exact product, version and build (KBs are build-specific); 1 file(s) were skipped (see Run info) - check they do not hold the evidence. KB applicability: product/version unknown - verify before citing.

---
_KB research is matched from the LogLens KB library, a dated snapshot of Broadcom knowledge-base research (summaries, not article text; not a live search). Open each article and confirm it applies to your exact build before acting._
