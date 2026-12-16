"""Read the logs that VMware's own support tools leave inside a vCenter support bundle.

Both tools register a vc-support manifest when they first run, so every later bundle carries their output:
  * vCert  (Broadcom KB 385107)  -> var/log/vmware/vCert/vCert.log
        "<ISO time> <TZ> <offset> INFO|ERROR Certificate for alias 'A' in store 'S' expires in N days"
        "... is expired", "... does not have the PNID (fqdn) in the Subject Alternative Name field",
        "... has no values in the Subject Alternative Name field",
        "... is signed with a deprecated Signature Algorithm", "... does not have the expected Key Usage Values"
  * VDT    (VCF Diagnostic Tool for vSphere, Broadcom KB 344917; MIT licence, (c) VMware)  -> var/log/vmware/vdt/vdt-report-YYYY-MM-DD-HHMMSS*
        section titles, then "[FAIL]<TAB>message" / "[WARN]<TAB>message" / "[PASS]<TAB>message"

This module only parses the text those tools write; it contains no code from either tool.
"""
import os
import re
import time
from calendar import timegm

VCERT_PATH = re.compile(r'(?:^|/)var/log/vmware/vcert/vcert\.log(?:\.\d+)?$', re.I)
VDT_PATH = re.compile(r'(?:^|/)var/log/vmware/vdt/vdt-report[^/]*$', re.I)

_ANSI = re.compile(r'\x1b\[[0-9;]*m')
_VC_TS = re.compile(r'^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)')
_VC_CERT = re.compile(r"Certificate for alias '([^']*)' in store '([^']*)' (.+?)\s*$")
_VC_DAYS = re.compile(r'expires in (-?\d+) days')
_VDT_NAME_TS = re.compile(r'vdt-report-(\d{4})-(\d\d)-(\d\d)-(\d\d)(\d\d)(\d\d)', re.I)
_VDT_RES = re.compile(r'^\s*\[(FAIL|WARN|PASS|INFO)\]\s*(.*)$')

WARN_DAYS = 30


def is_tool_log(rel):
    return bool(VCERT_PATH.search(rel) or VDT_PATH.search(rel))


def _ts(m):
    return timegm(tuple(int(x) for x in m.groups()) + (0, 0, 0))


# ------------------------------------------------------------------ vCert
def parse_vcert(text):
    """Latest state per (store, alias) across every vCert run in the log."""
    certs, runs = {}, set()
    for line in text.splitlines():
        m = _VC_CERT.search(line)
        if not m:
            continue
        tm = _VC_TS.match(line)
        ts = _ts(tm) if tm else 0
        if ts:
            runs.add(time.strftime('%Y-%m-%d', time.gmtime(ts)))
        alias, store, rest = m.groups()
        key = (store, alias)
        c = certs.get(key)
        if c is None or ts > c['ts']:          # a newer run replaces what an older run said
            c = certs[key] = dict(store=store, alias=alias, ts=ts, days=None, expired=False, issues=[])
        if ts < c['ts']:
            continue
        if rest.startswith('is expired'):
            c['expired'] = True
        elif _VC_DAYS.search(rest):
            c['days'] = int(_VC_DAYS.search(rest).group(1))
        elif 'PNID' in rest:
            p = re.search(r'PNID \(([^)]*)\)', rest)
            c['issues'].append('PNID %s not in SAN' % (p.group(1) if p else ''))
        elif 'no values in the Subject Alternative Name' in rest:
            c['issues'].append('no SAN')
        elif 'deprecated Signature Algorithm' in rest:
            c['issues'].append('deprecated signature algorithm')
        elif 'Key Usage' in rest:
            c['issues'].append('unexpected key usage')
    return dict(kind='vcert', certs=sorted(certs.values(), key=lambda c: (c['store'], c['alias'])), runs=sorted(runs))


# ------------------------------------------------------------------ VDT
def parse_vdt(text, name=''):
    m = _VDT_NAME_TS.search(name)
    ts = _ts(m) if m else 0
    section, results, prev_rule = 'General', [], False
    for raw in text.splitlines():
        line = _ANSI.sub('', raw).rstrip()
        if not line.strip():
            continue
        if set(line.strip()) == {'_'}:          # VDT draws a line of underscores above each section title
            prev_rule = True
            continue
        r = _VDT_RES.match(line)
        if r:
            results.append(dict(section=section, result=r.group(1), message=r.group(2).strip()))
        elif prev_rule:
            section = line.strip()
        prev_rule = False
    return dict(kind='vdt', ts=ts, results=results)


def parse_file(path, rel):
    with open(path, 'rt', encoding='utf-8', errors='replace') as fh:
        text = fh.read()
    rep = parse_vcert(text) if VCERT_PATH.search(rel) else parse_vdt(text, os.path.basename(rel))
    rep['file'] = rel
    return rep


# ------------------------------------------------------------------ findings
def report_findings(rep, win_start=None):
    """Finding-like dicts (same shape as reports.report_findings). Old runs are kept but marked stale."""
    out = []
    old = lambda ts: bool(win_start and ts and ts < win_start - 30 * 86400)
    if rep['kind'] == 'vcert':
        for c in rep['certs']:
            name = '%s / %s' % (c['store'], c['alias'])
            when = time.strftime('%Y-%m-%d', time.gmtime(c['ts'])) if c['ts'] else 'unknown date'
            if c['expired'] or (c['days'] is not None and c['days'] < 0):
                sev, what = 'critical', 'expired'
            elif c['days'] is not None and c['days'] <= WARN_DAYS:
                sev, what = 'high', 'expires in %d days' % c['days']
            elif c['issues']:
                sev, what = ('high' if any(i.startswith('PNID') for i in c['issues']) else 'medium'), ', '.join(c['issues'])
            else:
                continue
            if c['issues'] and what != ', '.join(c['issues']):
                what += '; ' + ', '.join(c['issues'])
            out.append(dict(source='vCert log', id='vcert.%s.%s' % (c['store'], c['alias']), title='vCert: %s %s' % (name, what),
                            severity=sev, topics=['certificate'], kb='385107',
                            advice='Reported by vCert on %s. Re-run vCert (View certificate status) to confirm the current state, '
                                   'then renew or replace with vCert after a snapshot/backup of every vCenter in the SSO domain.' % when,
                            stale=old(c['ts']), detail='vCert runs found: %s' % ', '.join(rep['runs'][-5:])))
    elif rep['kind'] == 'vdt':
        when = time.strftime('%Y-%m-%d %H:%M', time.gmtime(rep['ts'])) if rep['ts'] else 'unknown date'
        for i, r in enumerate(x for x in rep['results'] if x['result'] in ('FAIL', 'WARN')):
            sec = r['section']
            topic = ('certificate' if 'CERT' in sec.upper() else 'dns' if 'DNS' in sec.upper() else 'time' if 'NTP' in sec.upper()
                     else 'disk-space' if 'DISK' in sec.upper() else 'auth' if re.search('AUTH|VMDIR|SSO|AD ', sec.upper()) else 'services')
            out.append(dict(source='VDT', id='vdt.%d' % i, title='VDT %s: [%s] %s' % (sec.title(), r['result'], r['message'][:160]),
                            severity='high' if r['result'] == 'FAIL' else 'medium', topics=[topic], kb='344917',
                            advice='From the VDT report of %s (%s). Re-run VDT on the appliance to confirm before acting.' % (when, os.path.basename(rep['file'])),
                            stale=old(rep['ts']), detail=r['message'][:1500]))
    return out
