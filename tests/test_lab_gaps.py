"""Gaps found by running LogLens on the synthetic esx01-03 / vcsa01 lab bundles (lines invented, formats as seen there)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from lvx import rules


def fires(rid, line):
    r = rules.BY_ID[rid]
    return any(k in line.lower() for k in r['kws']) and bool(r['rx'].search(line))


class LabGaps(unittest.TestCase):
    def test_sha1_upgrade_block(self):
        for line in ('host=host-101 com.vmware.vcIntegrity.lifecycle.HostScan.UnsupportedSHA1Cert; certificate verification failed',
                     'upgrade_precheck: certificate verification failed: unsupported SHA-1 signature algorithm in castore.pem CA index=1',
                     'Precheck refused upgrade target ESXi 8.0; weak certificate signature algorithm sha1WithRSAEncryption in CA chain',
                     'vSphere SHA1 validation failed'):
            self.assertTrue(fires('esx.sha1_cert', line), line)
        self.assertFalse(fires('esx.sha1_cert', '        Signature Algorithm: sha1WithRSAEncryption'))   # a plain cert dump is not a failure

    def test_patch_rule_ignores_host_upgrade_prechecks(self):
        self.assertFalse(fires('vc.patch_failed', 'task-401 host-101 upgrade precheck failed: certificate verification failed'))
        self.assertTrue(fires('vc.patch_failed', 'Error: Installation failed - Precheck failed during vCenter patching'))

    def test_mtu_mismatch(self):
        self.assertTrue(fires('net.mtu_mismatch', 'NetVDS probe failed: MTU mismatch; vDS=1; vmk1=9000; large DF probe not acknowledged'))
        self.assertTrue(fires('net.mtu_mismatch', 'vmkping -I vmk1 -d -s 8972 192.0.2.12 failed: 100% packet loss'))
        self.assertIn('esx.vmotion', rules.BY_ID['net.mtu_mismatch']['root_for'])


if __name__ == '__main__':
    unittest.main()
