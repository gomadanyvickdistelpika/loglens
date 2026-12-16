"""MCE decoding (lvx/mce.py). The first sample is the README example of ConvertFrom-VMHostMCELog,
whose published decode (generic cache hierarchy, level 2, corrected) we must match."""
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..'))
from lvx import export, mce
from lvx.analyzer import Analyzer
from lvx.bundle import open_bundle

CORRECTED = ('2017-07-07T18:25:27.441Z cpu2:36681)MCE: 190: cpu1: bank3: status=0x9020000f0120100e: '
             '(VAL=1, OVFLW=0, UC=1, EN=1, PCC=1, S=0, AR=0), Addr:0x0 (invalid), Misc:0x0 (invalid)')
FATAL_MEM = ('2026-11-01T03:12:00.000Z cpu0:2097152)MCE: 222: cpu0: bank7: status=0xbe00000000800090: '
             '(VAL=1, OVFLW=0, UC=1, EN=1, PCC=1), Addr:0x12345000 (valid), Misc:0x0 (invalid)')


class Decode(unittest.TestCase):
    def test_matches_published_example(self):
        x = mce.decode(CORRECTED)
        self.assertEqual(x['meaning'], 'Generic cache hierarchy error (L2 cache)')
        self.assertEqual(x['severity'], 'corrected')
        self.assertEqual((x['cpu'], x['bank']), (1, 3))

    def test_fatal_memory_controller(self):
        x = mce.decode(FATAL_MEM)
        self.assertTrue(x['severity'].startswith('fatal'))
        self.assertEqual(x['area'], 'memory')
        self.assertIn('memory read', x['meaning'])
        self.assertEqual(x['address'], '0x12345000')

    def test_simple_and_unknown_codes(self):
        self.assertEqual(mce.error_code(0x0005)[0], 'Internal parity error')
        self.assertIn('Bus / interconnect', mce.error_code(0x0800)[0])
        self.assertIn('vendor', mce.error_code(0x2000)[0])

    def test_many_sorts_fatal_first(self):
        out = mce.decode_many([CORRECTED, FATAL_MEM, CORRECTED, 'no mce here'])
        self.assertEqual(len(out), 2)
        self.assertTrue(out[0]['severity'].startswith('fatal'))


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        p = os.path.join(self.d, 'var', 'run', 'log')
        os.makedirs(p)
        with open(os.path.join(p, 'vmkernel.log'), 'w') as fh:
            fh.write(FATAL_MEM + '\n' + FATAL_MEM.replace('03:12:00', '03:12:05') + '\n')

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_mce_status_rule_and_export(self):
        res = Analyzer(open_bundle('m', self.d), issue='host purple screen at 03:12').run()
        f = [f for f in res['findings'] if f['id'] == 'esx.mce_status']
        self.assertTrue(f, 'esx.mce_status did not fire')
        self.assertEqual(f[0]['mce'][0]['area'], 'memory')
        self.assertIn('MCE decoded', export.render(res, 'md')[0])


if __name__ == '__main__':
    unittest.main()
