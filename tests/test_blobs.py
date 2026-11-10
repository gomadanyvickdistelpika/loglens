import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from lvx.analyzer import strip_blobs
from lvx.rules import R


class BlobTests(unittest.TestCase):
    NOISE = ('2026-10-28T08:00:00.000Z debug vmkernel[8192]: [Originator@6876 sub=DiagnosticTrace] synthetic=true host=esx03 '
             'seq=000000000475 traceSampleB64=SHpsodk0ogRMBvSddKUZL25jFwjOjeto/sbIIA/7MWqgc/PzPpof3Yk2f+PBuml2fYGCT+lZH1gJNpH9T1q9NCqmLkWwXYPa8W6iXK1Ez6')

    def test_blob_removed(self):
        out = strip_blobs(self.NOISE)
        self.assertIn('<blob>', out)
        self.assertNotIn('psod', out.lower())
        self.assertIn('seq=000000000475', out)

    def test_no_rule_matches_blob_line(self):
        low = strip_blobs(self.NOISE).lower()
        for r in R:
            if any(k in low for k in r['kws']):
                self.assertIsNone(r['rx'].search(strip_blobs(self.NOISE)), r.get('id'))

    def test_paths_and_real_lines_untouched(self):
        p = '2026-10-28T09:40:06.000Z error hostd[1]: consolidateDisks failed: Failed to lock the file /vmfs/volumes/65400001-00000001-0001-020000000001/app-h03-03/app-h03-03-000001.vmdk'
        self.assertEqual(strip_blobs(p), p)
        lc = 'x' * 20 + ' ' + '/usr/lib/vmware/very/long/lowercase/path/without/any/upper/case/or/digits/in/it/at/all/ok'
        self.assertEqual(strip_blobs(lc), lc)


if __name__ == '__main__':
    unittest.main()
