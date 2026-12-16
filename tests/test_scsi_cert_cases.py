"""Synthetic case contracts. Failures must stay visible; do not weaken the fixtures."""
import hashlib
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools import build_scsi_cert_cases as cases
from lvx import export, scsi
from lvx.analyzer import Analyzer
from lvx.bundle import open_bundle


class ScsiCertCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='lvx_scsi_cert_cases_')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.out = Path(cls.temp.name)
        cls.manifest = cases.build_all(cls.out)
        cls.results, cls.raw = {}, {}
        for row in cls.manifest['bundles']:
            c = next(c for c in cases.CASES if c['id'] == row['id'])
            path = cls.out / row['file']
            bundle = open_bundle(c['id'], str(path))
            try:
                cls.results[c['id']] = Analyzer(bundle, issue=c['ticket'], anchor=c['epoch']).run()
                cls.raw[c['id']] = {e['path']: Path(bundle.resolve(e['path'])).read_text(encoding='utf-8')
                                    for e in bundle.list_files()}
            finally:
                bundle.close()

    def result(self, cid):
        if cid not in self.results:
            self.skipTest('openssl not installed; ' + cid + ' certificate case skipped')
        return self.results[cid]

    def assert_top(self, cid):
        result = self.result(cid)
        expected = next(c['expect'] for c in cases.CASES if c['id'] == cid)
        ids = [f['id'] for f in result['findings']]
        self.assertTrue(ids, cid + ': no findings')
        self.assertIn(ids[0], expected, '%s: expected %s first; ranked %s' % (cid, expected, ids[:6]))
        return result

    def assert_sense(self, cid, name):
        result = self.result(cid)
        finding = next(f for f in result['findings'] if f['id'] == 'esx.scsi_sense')
        self.assertTrue(any(x['sense'] and x['sense']['key_name'] == name for x in finding['scsi']), cid)
        self.assertIn('SCSI decoded', export.render(result, 'md')[0])
        return finding

    def test_E1_medium_error(self):
        self.assert_sense('E1', 'MEDIUM ERROR')
        self.assert_top('E1')

    def test_E2_hba_timeouts(self):
        result = self.result('E2')
        finding = next(f for f in result['findings'] if f['id'] == 'esx.scsi_sense')
        self.assertEqual({x['host']['name'] for x in finding['scsi']}, {'TIMEOUT', 'ABORT'})
        self.assertEqual({x['command']['name'] for x in finding['scsi']}, {'READ(10)', 'WRITE(16)'})
        self.assertTrue(all(x['sense'] is None for x in finding['scsi']))
        self.assert_top('E2')

    def test_E3_thin_lun(self):
        finding = self.assert_sense('E3', 'DATA PROTECT')
        self.assertIn('thin LUN out of space', finding['scsi'][0]['sense']['asc_meaning'])
        self.assertIn('VM paused', self.raw['E3'][cases.VMLOG])
        self.assert_top('E3')

    def test_E4_psod_above_harmless_noise(self):
        result = self.result('E4')
        finding = next(f for f in result['findings'] if f['id'] == 'esx.scsi_sense')
        self.assertTrue(finding['scsi'])
        self.assertTrue(all(x['benign'] for x in finding['scsi']))
        self.assertTrue(all('Usually harmless' in x['summary'] for x in finding['scsi']))
        self.assert_sense('E4', 'ILLEGAL REQUEST')
        self.assert_top('E4')

    def test_E5_unknown_vendor(self):
        finding = self.assert_sense('E5', 'VENDOR SPECIFIC')
        self.assertIn('Vendor or uncommon code', finding['scsi'][0]['summary'])
        self.assert_top('E5')

    def test_V1_expired(self):
        result = self.result('V1')
        machine = next(c for c in result['certificates']['certificates'] if c['cn'] == 'vc01.corp.example.test')
        self.assertEqual(machine['days_left'], -2)
        self.assertEqual(machine['status'], 'expired')
        self.assert_top('V1')

    def test_V2_expiring(self):
        result = self.result('V2')
        sts = next(c for c in result['certificates']['certificates'] if c['cn'] == 'sts-signing.example.test')
        self.assertEqual(sts['days_left'], 20)
        self.assertEqual(sts['status'], 'expiring')
        self.assert_top('V2')

    def test_V3_pnid(self):
        result = self.result('V3')
        self.assertEqual(result['certificates']['hostname'], 'vc01.corp.example.test')
        self.assertTrue(any(c['pnid_missing'] for c in result['certificates']['certificates']))
        self.assert_top('V3')

    def test_H1_healthy(self):
        result = self.result('H1')
        self.assertFalse([f for f in result['findings'] if f['id'].startswith('cert.') or f['id'] == 'esx.scsi_sense'])
        self.assertTrue(all(c['days_left'] > 300 and not c['pnid_missing'] for c in result['certificates']['certificates']))
        self.assertEqual(result['findings'], [])
        self.assertFalse(any('ScsiDeviceIO' in text for text in self.raw['H1'].values()))

    def test_bundle_integrity_and_size(self):
        for row in self.manifest['bundles']:
            with self.subTest(case=row['id']):
                path = self.out / row['file']
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), row['sha256'])
                self.assertLessEqual(path.stat().st_size, 2_000_000_000)
                with tarfile.open(path) as tar:
                    members = tar.getmembers()
                    self.assertTrue(all(m.isfile() and '..' not in m.name.split('/') for m in members))
                    self.assertTrue(10 <= len(members) <= 30)
                    self.assertEqual(sum(m.size for m in members), row['extracted_bytes'])
                    self.assertLessEqual(sum(m.size for m in members), 2_000_000_000)
                    self.assertFalse(any(m.name.endswith(('.key', 'key.pem')) for m in members))

    def test_fault_distributions(self):
        e1 = [l for l in self.raw['E1'][cases.KERNEL].splitlines() if scsi.decode(l)]
        self.assertTrue(40 <= len(e1) <= 80)
        incident = next(c['epoch'] for c in cases.CASES if c['id'] == 'E1')
        from lvx.timeparse import parse_ts
        self.assertTrue(all(0 <= parse_ts(l) - incident <= 600 for l in e1))
        e4 = [l for l in self.raw['E4'][cases.KERNEL].splitlines() if 'Cmd(' in l]
        self.assertEqual(len(e4), 673)
        self.assertEqual(parse_ts(e4[-1]) - parse_ts(e4[0]), 7 * 86400)
        self.assertEqual({parse_ts(b) - parse_ts(a) for a, b in zip(e4, e4[1:])}, {900})

    def test_certificate_pem_and_text_agree(self):
        for cid in ('V1', 'V2', 'V3', 'H1'):
            with self.subTest(case=cid):
                self.result(cid)
                from lvx import certs
                text = certs._text_dumps(self.raw[cid][cases.VECS])
                pem = [certs._decode_pem(self.raw[cid]['etc/ssl/' + name]) for name in ('machine.crt', 'sts.pem')]
                self.assertEqual(len(text), 2)
                self.assertTrue(all(pem))
                self.assertEqual({(c['cn'], c['not_after'], tuple(c['san'])) for c in text},
                                 {(c['cn'], c['not_after'], tuple(c['san'])) for c in pem})

    def test_reproducible_archives(self):
        other = self.out / 'second-build'
        again = cases.build_all(other)
        self.assertEqual(self.manifest, again)
        for row in again['bundles']:
            self.assertEqual((self.out / row['file']).read_bytes(), (other / row['file']).read_bytes())

    def test_missing_openssl_is_explicit_skip(self):
        with patch.object(cases.shutil, 'which', return_value=None):
            result = cases.build_all(self.out / 'without-openssl')
        self.assertEqual([r['id'] for r in result['bundles']], ['E1', 'E2', 'E3', 'E4', 'E5'])
        self.assertEqual([r['id'] for r in result['skipped']], ['V1', 'V2', 'V3', 'H1'])

    def test_size_guard_rejects_without_publishing(self):
        c = cases.CASES[0]
        with self.assertRaisesRegex(ValueError, 'payload exceeds'):
            cases.write_bundle(c, cases.esxi_files(c), self.out / 'too-large', max_bytes=1)
        self.assertFalse((self.out / 'too-large').exists())
        # A tiny payload still has a gzip/tar header: exercise the archive guard too.
        with self.assertRaisesRegex(ValueError, 'archive exceeds'):
            cases.write_bundle(c, {'file%d.txt' % n: '' for n in range(10)}, self.out / 'archive-limit', max_bytes=1)
        self.assertFalse(list((self.out / 'archive-limit').iterdir()))


if __name__ == '__main__':
    unittest.main()
