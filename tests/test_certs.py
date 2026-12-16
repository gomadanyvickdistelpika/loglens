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


if __name__ == '__main__':
    unittest.main()
