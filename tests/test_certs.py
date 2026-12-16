"""Certificate scan: expired / expiring within 30 days / PNID missing from SAN. Uses throwaway self-signed
certificates for invented hosts (example.test). Skipped if the openssl command is not installed."""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..'))
from lvx import export
from lvx.analyzer import Analyzer
from lvx.bundle import open_bundle

HAVE_OPENSSL = shutil.which('openssl') is not None


def make_cert(path, cn, san, days):
    key = path + '.key'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', path,
                    '-days', str(days), '-subj', '/CN=' + cn, '-addext', 'subjectAltName=' + san],
                   check=True, capture_output=True)
    os.unlink(key)


@unittest.skipUnless(HAVE_OPENSSL, 'openssl not installed')
class CertScan(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        for sub in ('etc', 'etc/ssl', 'var/log/vmware/vpxd'):
            os.makedirs(os.path.join(self.d, sub))
        with open(os.path.join(self.d, 'etc', 'hostname'), 'w') as fh:
            fh.write('vc01.example.test\n')
        make_cert(os.path.join(self.d, 'etc/ssl/machine.crt'), 'vc01.lab.test', 'DNS:vc01.lab.test', 400)   # PNID missing
        make_cert(os.path.join(self.d, 'etc/ssl/sts.pem'), 'ssoserverSign', 'DNS:ssoserversign.example.test', 10)  # expired at anchor
        make_cert(os.path.join(self.d, 'etc/ssl/vsan.crt'), 'vsan-health', 'DNS:vsan.example.test', 60)  # expiring at anchor
        self.anchor = int(time.time()) + 40 * 86400
        ts = time.strftime('%Y-%m-%dT%H:%M:%S.000Z', time.gmtime(self.anchor))
        with open(os.path.join(self.d, 'var/log/vmware/vpxd/vpxd.log'), 'w') as fh:
            fh.write(ts + ' info vpxd[1] [Originator@6876 sub=Default] started\n')

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_three_findings_and_inventory(self):
        res = Analyzer(open_bundle('c', self.d), issue='vSphere Client login fails, certificate error', anchor=self.anchor).run()
        ids = {f['id']: f for f in res['findings']}
        self.assertIn('cert.expired', ids)
        self.assertIn('ssoserverSign', ids['cert.expired']['title'])
        self.assertIn('cert.expiring', ids)
        self.assertIn('vsan-health', ids['cert.expiring']['title'])
        self.assertIn('cert.pnid_missing', ids)
        self.assertIn('vc01.example.test', ids['cert.pnid_missing']['title'])
        self.assertEqual(res['certificates']['hostname'], 'vc01.example.test')
        self.assertEqual(len(res['certificates']['certificates']), 3)
        md = export.render(res, 'md')[0]
        self.assertIn('Certificate already expired', md)

    def test_healthy_bundle_has_no_cert_findings(self):
        for f in ('etc/ssl/machine.crt', 'etc/ssl/sts.pem', 'etc/ssl/vsan.crt'):
            os.unlink(os.path.join(self.d, f))
        make_cert(os.path.join(self.d, 'etc/ssl/machine.crt'), 'vc01.example.test', 'DNS:vc01.example.test', 400)
        res = Analyzer(open_bundle('c', self.d), issue='slow UI', anchor=self.anchor).run()
        self.assertFalse([f for f in res['findings'] if f['id'].startswith('cert.')])



def ldif_entry(pem_path, dn):
    """Wrap a PEM file as an LDIF userCertificate:: entry folded at 76 columns, like vc-support's sts-certificates.txt."""
    import base64
    import ssl as _ssl
    with open(pem_path) as fh:
        der = _ssl.PEM_cert_to_DER_cert(fh.read())
    line = 'userCertificate:: ' + base64.b64encode(der).decode()
    folded = [line[:76]] + [' ' + line[i:i + 75] for i in range(76, len(line), 75)]
    return 'dn: %s\n%s\n\n' % (dn, '\n'.join(folded))


@unittest.skipUnless(HAVE_OPENSSL, 'openssl not installed')
class RealVcSupportLayout(unittest.TestCase):
    """Mirrors the layout seen in a real vCenter 8.0 U3 vc-support bundle (names only; all content invented)."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        root = os.path.join(self.d, 'vc-vc01.corp.example.test-2026-12-01--10.00-12345')
        self.root = root
        for sub in ('etc/vmware-vpx/ssl', 'commands', 'var/log/vmware/vpxd',
                    'var/core/software-update/updates/8.0.3/scripts/eam/lib'):
            os.makedirs(os.path.join(root, sub))
        with open(os.path.join(root, 'commands/uname_-a.txt'), 'w') as fh:
            fh.write('Linux vc01.corp.example.test 6.1.0 #1 SMP x86_64 GNU/Linux\n')
        ssl_dir = os.path.join(root, 'etc/vmware-vpx/ssl')
        make_cert(os.path.join(ssl_dir, 'rui.crt'), 'vc01.corp.example.test', 'DNS:vc01.corp.example.test', 400)
        make_cert(os.path.join(ssl_dir, 'vcsoluser.crt'), 'vpxd-extension', 'DNS:vc01.corp.example.test', 400)
        tmp = os.path.join(self.d, 'sts.pem')
        make_cert(tmp, 'ssoserverSign', 'DNS:vc01.corp.example.test', 15)   # expires 15 days after "now"
        with open(os.path.join(root, 'commands/sts-certificates.txt'), 'w') as fh:
            fh.write(ldif_entry(tmp, 'cn=TenantCredential-1,cn=vsphere.local,cn=Tenants,cn=IdentityManager,cn=Services,dc=vsphere,dc=local'))
        # An already-expired cert inside an installer payload CA bundle: must be ignored.
        make_cert(os.path.join(root, 'var/core/software-update/updates/8.0.3/scripts/eam/lib/ca-bundle.crt'), 'Old Public Root', 'DNS:old.example.test', 1)
        self.anchor = int(time.time()) + 5 * 86400
        ts = time.strftime('%Y-%m-%dT%H:%M:%S.000Z', time.gmtime(self.anchor))
        with open(os.path.join(root, 'var/log/vmware/vpxd/vpxd.log'), 'w') as fh:
            fh.write(ts + ' info vpxd[1] [Originator@6876 sub=Default] started\n')

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_ldif_sts_uname_hostname_and_skips_payload_ca_bundle(self):
        res = Analyzer(open_bundle('vc', self.d), issue='vSphere Client login slow', anchor=self.anchor).run()
        inv = res['certificates']
        self.assertEqual(inv['hostname'], 'vc01.corp.example.test')
        cns = {c['cn'] for c in inv['certificates']}
        self.assertEqual(cns, {'vc01.corp.example.test', 'vpxd-extension', 'ssoserverSign'})
        ids = {f['id']: f for f in res['findings']}
        self.assertIn('cert.expiring', ids)
        self.assertIn('ssoserverSign', ids['cert.expiring']['title'])
        self.assertNotIn('cert.expired', ids)          # the payload ca-bundle cert was skipped
        self.assertNotIn('cert.pnid_missing', ids)     # rui.crt SAN contains the FQDN


if __name__ == '__main__':
    unittest.main()
