"""SCSI sense decoding: unit tests plus one end-to-end run on a synthetic (invented) ESXi log."""
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..'))
from lvx import export, scsi
from lvx.analyzer import Analyzer
from lvx.bundle import open_bundle

MEDIUM = ('2026-12-01T10:00:00.123Z cpu6:2097181)WARNING: ScsiDeviceIO: 4325: Cmd(0x45d8c0) 0x2a, CmdSN 0x1 '
          'from world 0 to dev "naa.600601604d3f4e00" failed H:0x0 D:0x2 P:0x0 Valid sense data: 0x3 0x11 0x0.')
ABORT = ('2026-12-01T10:00:05.000Z cpu6:2097181)WARNING: ScsiDeviceIO: 3449: Cmd(0x45d2c0) 0x28, CmdSN 0x2 '
         'from world 0 to dev "naa.600601604d3f4e00" failed H:0x5 D:0x0 P:0x0')
BENIGN = ('2026-12-01T10:00:06.000Z cpu1:2097100)ScsiDeviceIO: 4325: Cmd(0x45d8c1) 0x85, CmdSN 0x3 from world 0 '
          'to dev "naa.600601604d3f4e00" failed H:0x0 D:0x2 P:0x0 Valid sense data: 0x5 0x20 0x0.')
THIN = ('2026-12-01T10:00:07.000Z cpu1:2097100)ScsiDeviceIO: 4325: Cmd(0x45d8c2) 0x2a, CmdSN 0x4 from world 0 '
        'to dev "naa.600601604d3f4e00" failed H:0x0 D:0x2 P:0x0 Valid sense data: 0x7 0x27 0x7.')


class DecodeTests(unittest.TestCase):
    def test_medium_error(self):
        x = scsi.decode(MEDIUM)
        self.assertEqual(x['command']['name'], 'WRITE(10)')
        self.assertEqual(x['device']['name'], 'CHECK CONDITION')
        self.assertEqual(x['sense']['key_name'], 'MEDIUM ERROR')
        self.assertEqual(x['sense']['asc_meaning'], 'Unrecovered read error')
        self.assertEqual(x['device_id'], 'naa.600601604d3f4e00')
        self.assertFalse(x['benign'])

    def test_host_abort(self):
        x = scsi.decode(ABORT)
        self.assertEqual(x['host']['name'], 'ABORT')
        self.assertIsNone(x['sense'])
        self.assertIn('READ(10)', x['summary'])

    def test_benign_ata_passthrough(self):
        x = scsi.decode(BENIGN)
        self.assertTrue(x['benign'])
        self.assertIn('Usually harmless', x['summary'])

    def test_thin_out_of_space(self):
        x = scsi.decode(THIN)
        self.assertEqual(x['sense']['key_name'], 'DATA PROTECT')
        self.assertIn('thin LUN out of space', x['sense']['asc_meaning'])

    def test_unknown_asc_is_flagged_not_invented(self):
        x = scsi.decode(MEDIUM.replace('0x3 0x11 0x0', '0x3 0xee 0x9'))
        self.assertIn('Vendor or uncommon code', x['sense']['asc_meaning'])

    def test_no_status(self):
        self.assertIsNone(scsi.decode('hostd: all good'))

    def test_many_dedup_and_benign_last(self):
        out = scsi.decode_many([BENIGN, MEDIUM, MEDIUM, ABORT])
        self.assertEqual(len(out), 3)
        self.assertTrue(out[-1]['benign'])


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        p = os.path.join(self.d, 'var', 'run', 'log')
        os.makedirs(p)
        with open(os.path.join(p, 'vmkernel.log'), 'w') as fh:
            fh.write('\n'.join([MEDIUM, ABORT, MEDIUM.replace('10:00:00', '10:01:00')]) + '\n')

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_finding_carries_decode_and_exports_show_it(self):
        res = Analyzer(open_bundle('scsi', self.d), issue='datastore write errors, VMs slow').run()
        f = [f for f in res['findings'] if f['id'] == 'esx.scsi_sense']
        self.assertTrue(f, 'scsi rule did not fire')
        self.assertTrue(any(x['sense'] and x['sense']['key_name'] == 'MEDIUM ERROR' for x in f[0]['scsi']))
        self.assertIn('SCSI decoded', export.render(res, 'md')[0])
        self.assertIn('SCSI decoded', export.render(res, 'html')[0])


if __name__ == '__main__':
    unittest.main()
