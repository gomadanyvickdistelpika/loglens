"""vCert log and VDT report reading (lvx/vmtools.py). All content invented; formats follow the tools' output."""
import os
import shutil
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..'))
from lvx import export, vmtools
from lvx.analyzer import Analyzer
from lvx.bundle import open_bundle

ANCHOR = 1796000000                     # fixed incident time (2026-11)
DAY = time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(ANCHOR - 3600))
OLD = time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(ANCHOR - 200 * 86400))

VCERT_LOG = '\n'.join([
    # an old run: machine SSL was fine then
    "%s UTC +00:00 INFO Certificate for alias '__MACHINE_CERT' in store 'MACHINE_SSL_CERT' expires in 300 days" % OLD,
    # the latest run
    "%s UTC +00:00 INFO Certificate for alias '__MACHINE_CERT' in store 'MACHINE_SSL_CERT' expires in 12 days" % DAY,
    "%s UTC +00:00 INFO Certificate for alias '__MACHINE_CERT' in store 'MACHINE_SSL_CERT' does not have the PNID (vc01.corp.example.test) in the Subject Alternative Name field" % DAY,
    "%s UTC +00:00 ERROR Certificate for alias 'vpxd-extension' in store 'vpxd-extension' is expired" % DAY,
    "%s UTC +00:00 INFO Certificate for alias 'vsphere-webclient' in store 'vsphere-webclient' expires in 700 days" % DAY,
    "%s UTC +00:00 INFO Certificate for alias 'sms_self_signed' in store 'SMS' is signed with a deprecated Signature Algorithm" % DAY,
]) + '\n'

VDT_REPORT = '\n'.join([
    '\x1b[4;96m' + '_' * 26, '   VC CERTIFICATE CHECK   \x1b[0m',
    '\x1b[91m[FAIL]\x1b[0m\tMachine SSL certificate expires in 12 days',
    '\x1b[32m[PASS]\x1b[0m\tTrusted roots are valid',
    '\x1b[4;96m' + '_' * 15, '   NTP CHECK   \x1b[0m',
    '\x1b[93m[WARN]\x1b[0m\tTime drift of 4 seconds with 192.0.2.10',
]) + '\n'


class Parse(unittest.TestCase):
    def test_vcert_latest_run_wins(self):
        r = vmtools.parse_vcert(VCERT_LOG)
        by = {(c['store'], c['alias']): c for c in r['certs']}
        m = by[('MACHINE_SSL_CERT', '__MACHINE_CERT')]
        self.assertEqual(m['days'], 12)
        self.assertIn('PNID vc01.corp.example.test not in SAN', m['issues'])
        self.assertTrue(by[('vpxd-extension', 'vpxd-extension')]['expired'])
        self.assertEqual(len(r['runs']), 2)

    def test_vcert_findings(self):
        f = {x['id']: x for x in vmtools.report_findings(vmtools.parse_vcert(VCERT_LOG))}
        self.assertEqual(f['vcert.vpxd-extension.vpxd-extension']['severity'], 'critical')
        self.assertEqual(f['vcert.MACHINE_SSL_CERT.__MACHINE_CERT']['severity'], 'high')
        self.assertIn('expires in 12 days', f['vcert.MACHINE_SSL_CERT.__MACHINE_CERT']['title'])
        self.assertEqual(f['vcert.SMS.sms_self_signed']['severity'], 'medium')
        self.assertNotIn('vcert.vsphere-webclient.vsphere-webclient', f)      # healthy: no finding

    def test_vdt_sections_and_ansi(self):
        r = vmtools.parse_vdt(VDT_REPORT, 'vdt-report-2026-11-09-101500.txt')
        self.assertEqual([(x['section'], x['result']) for x in r['results']],
                         [('VC CERTIFICATE CHECK', 'FAIL'), ('VC CERTIFICATE CHECK', 'PASS'), ('NTP CHECK', 'WARN')])
        f = vmtools.report_findings(dict(r, file='var/log/vmware/vdt/vdt-report-2026-11-09-101500.txt'))
        self.assertEqual([x['severity'] for x in f], ['high', 'medium'])
        self.assertEqual(f[0]['topics'], ['certificate'])
        self.assertEqual(f[1]['topics'], ['time'])


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        root = os.path.join(self.d, 'vc-vc01.corp.example.test-2026-11-09--10.20-1')
        for sub in ('var/log/vmware/vCert', 'var/log/vmware/vdt', 'var/log/vmware/vpxd'):
            os.makedirs(os.path.join(root, sub))
        with open(os.path.join(root, 'var/log/vmware/vCert/vCert.log'), 'w') as fh:
            fh.write(VCERT_LOG)
        with open(os.path.join(root, 'var/log/vmware/vdt/vdt-report-2026-11-09-101500.txt'), 'w') as fh:
            fh.write(VDT_REPORT)
        ts = time.strftime('%Y-%m-%dT%H:%M:%S.000Z', time.gmtime(ANCHOR))
        with open(os.path.join(root, 'var/log/vmware/vpxd/vpxd.log'), 'w') as fh:
            fh.write(ts + ' info vpxd[1] [Originator@6876 sub=Default] started\n')

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_reports_reach_the_result_and_exports(self):
        res = Analyzer(open_bundle('t', self.d), issue='certificate warning in vSphere Client', anchor=ANCHOR).run()
        kinds = sorted(r['kind'] for r in res['reports'])
        self.assertEqual(kinds, ['vcert', 'vdt'])
        md = export.render(res, 'md')[0]
        self.assertIn('vpxd-extension', md)
        self.assertIn('VDT', md)


if __name__ == '__main__':
    unittest.main()
