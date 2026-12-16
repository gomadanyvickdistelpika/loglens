"""Certificate scan of a bundle: expired, expiring soon, and hostname (PNID) missing from the SAN.

Reads (1) PEM certificates in any small text file of the bundle (.crt/.pem/.cer, VECS exports, config
dirs; in a real vc-support bundle: etc/vmware-vpx/ssl/rui.crt, vcsoluser.crt, data-encipherment.crt),
(2) LDIF exports with base64 userCertificate:: values (vc-support commands/sts-certificates.txt: STS
signing and trusted chain), and (3) openssl-style text dumps ("Subject: ... Not After : ..."), as produced by
`vecs-cli entry list --text` or `openssl x509 -text`. Standard library only.

Hostname (PNID) comes from etc/hostname, or commands/uname_-a.txt in vc-support bundles. Public CA
bundles, installer payloads (var/core/software-update) and test fixtures are skipped.

The reference time is the incident anchor (or the newest log line), not "now", so an old bundle is
judged as of when it was collected. Triage aid: confirm with vecs-cli / openssl on the live system.
"""
import os
import re
import ssl
import tempfile
import time
from calendar import timegm

WARN_DAYS = 30
MAX_SIZE = 2_000_000
_PEM = re.compile(r'-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----')
_NAME = re.compile(r'\.(?:crt|pem|cer|txt|out|log)$|(?:^|/)(?:vecs|certificate|certs?|ssl)[^/]*$|(?:^|/)commands/', re.I)
_TXT_SUBJ = re.compile(r'^\s*Subject:\s*(.+)$', re.M)
_TXT_AFTER = re.compile(r'Not After\s*:\s*([A-Z][a-z]{2}\s+\d+\s+[\d:]+\s+\d{4})\s*GMT', re.M)
_TXT_SAN = re.compile(r'X509v3 Subject Alternative Name:\s*\n\s*(.+)', re.M)
_HOSTNAME_FILES = re.compile(r'(?:^|/)etc/hostname$|(?:^|/)commands/hostname[^/]*$', re.I)
_UNAME_FILES = re.compile(r'(?:^|/)commands/uname_-a\.txt$', re.I)
# Copies of public CA bundles, installer payloads and test fixtures: not this system's certificates.
_SKIP = re.compile(r'software-update/|/tests?/|ca-bundle|cacerts|/certifi/|/jre/|/python[\d.]*/site-packages/', re.I)
# LDIF exports (vc-support commands/sts-certificates.txt): base64 DER in userCertificate:: attributes.
_LDIF_CERT = re.compile(r'^userCertificate(?:;binary)?::\s*(\S+)', re.I | re.M)


def _parse_gmt(s):
    return timegm(time.strptime(' '.join(s.split()), '%b %d %H:%M:%S %Y'))


def _decode_pem(pem):
    fd, path = tempfile.mkstemp(suffix='.pem')
    try:
        with os.fdopen(fd, 'w') as fh:
            fh.write(pem)
        d = ssl._ssl._test_decode_cert(path)
    except Exception:
        return None
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    cn = next((v for rdn in d.get('subject', ()) for k, v in rdn if k == 'commonName'), '')
    issuer = next((v for rdn in d.get('issuer', ()) for k, v in rdn if k == 'commonName'), '')
    san = [v.lower() for k, v in d.get('subjectAltName', ()) if k in ('DNS', 'IP Address')]
    try:
        na = _parse_gmt(d['notAfter'].replace(' GMT', ''))
    except (KeyError, ValueError):
        return None
    return dict(cn=cn, issuer=issuer, san=san, not_after=na, serial=d.get('serialNumber', ''))


def _ldif_certs(text):
    """Certificates stored as base64 DER in LDIF userCertificate:: attributes (folded lines unfolded first)."""
    import base64
    import textwrap
    unfolded = re.sub(r'\r?\n ', '', text)
    out = []
    for m in _LDIF_CERT.finditer(unfolded):
        try:
            der = base64.b64decode(m.group(1), validate=False)
        except ValueError:
            continue
        pem = '-----BEGIN CERTIFICATE-----\n' + '\n'.join(textwrap.wrap(base64.b64encode(der).decode(), 64)) + '\n-----END CERTIFICATE-----\n'
        c = _decode_pem(pem)
        if c:
            out.append(c)
    return out


def _text_dumps(text):
    """Certificates described in openssl -text style output (no PEM)."""
    out = []
    for m in _TXT_AFTER.finditer(text):
        before = text[max(0, m.start() - 3000):m.start()]
        subj = _TXT_SUBJ.findall(before)
        cn = ''
        if subj:
            c = re.search(r'CN\s*=\s*([^,/\n]+)', subj[-1])
            cn = c.group(1).strip() if c else subj[-1].strip()[:120]
        after = text[m.end():m.end() + 3000]
        sm = _TXT_SAN.search(after)
        san = [x.split(':', 1)[1].strip().lower() for x in sm.group(1).split(',') if ':' in x] if sm else []
        try:
            out.append(dict(cn=cn, issuer='', san=san, not_after=_parse_gmt(m.group(1)), serial=''))
        except ValueError:
            continue
    return out


def hostname(bundle, files):
    for e in files:
        if _HOSTNAME_FILES.search(e['path']):
            try:
                with open(bundle.resolve(e['path']), 'r', encoding='utf-8', errors='replace') as fh:
                    h = fh.readline().strip().lower()
                if h and '.' in h and ' ' not in h:
                    return h
            except OSError:
                continue
    for e in files:  # vc-support has no etc/hostname; `uname -a` carries the FQDN as its second field
        if _UNAME_FILES.search(e['path']):
            try:
                with open(bundle.resolve(e['path']), 'r', encoding='utf-8', errors='replace') as fh:
                    parts = fh.readline().split()
                if len(parts) > 1 and '.' in parts[1]:
                    return parts[1].strip().lower()
            except OSError:
                continue
    return None


def scan(bundle, files, ref_ts):
    """Return a list of certificate dicts with status: expired / expiring / ok, plus pnid_missing."""
    seen, certs = set(), []
    host = hostname(bundle, files)
    for e in files:
        rel = e['path']
        if e.get('size', 0) > MAX_SIZE or not _NAME.search(rel) or _SKIP.search(rel):
            continue
        try:
            with open(bundle.resolve(rel), 'r', encoding='utf-8', errors='replace') as fh:
                text = fh.read()
        except OSError:
            continue
        found = [c for c in (_decode_pem(p) for p in _PEM.findall(text)) if c]
        if not found and 'userCertificate' in text:
            found = _ldif_certs(text)
        if not found and 'Not After' in text:
            found = _text_dumps(text)
        for c in found:
            key = (c['cn'], c['not_after'], c['serial'])
            if key in seen:
                continue
            seen.add(key)
            days = int((c['not_after'] - ref_ts) // 86400)
            c.update(file=rel, days_left=days,
                     status='expired' if days < 0 else 'expiring' if days <= WARN_DAYS else 'ok',
                     not_after_iso=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(c['not_after'])))
            # PNID check: only for certificates issued to this host (CN/SAN shares its short name)
            short = host.split('.')[0] if host else None
            names = [c['cn'].lower()] + c['san']
            c['pnid_missing'] = bool(host and any(n.split('.')[0] == short for n in names if n) and host not in c['san'])
            certs.append(c)
    return host, certs
