"""Scanning in worker processes must give exactly the same result as scanning in one process."""
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen
from lvx.analyzer import analyze, worker_count, PARALLEL_MIN_BYTES
from lvx.bundle import open_bundle


def _run(src, truth, workers):
    old = os.environ.get('LVX_WORKERS')
    os.environ['LVX_WORKERS'] = str(workers)
    try:
        b = open_bundle('t', src)
        try:
            res = analyze(b, issue=truth['issue'], anchor=truth['anchor'], before_s=24 * 3600, after_s=3 * 3600)
        finally:
            b.close()
    finally:
        if old is None:
            del os.environ['LVX_WORKERS']
        else:
            os.environ['LVX_WORKERS'] = old
    used = res['stats'].pop('workers')
    res['stats'].pop('seconds')
    return res, used


class ParallelTests(unittest.TestCase):
    def test_same_result_as_single_process(self):
        base = tempfile.mkdtemp(prefix='lvx_par_')
        try:
            for name in list(gen.S)[:3]:
                src = os.path.join(base, name)
                truth = gen.build_dir(src, name)
                serial, used1 = _run(src, truth, 1)
                parallel, used3 = _run(src, truth, 3)
                self.assertEqual(used1, 1)
                self.assertGreater(used3, 1, 'worker processes were not used')
                self.assertTrue(serial['findings'], name)
                self.assertEqual(serial, parallel, name)
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_small_bundles_stay_in_process(self):
        old = os.environ.pop('LVX_WORKERS', None)
        try:
            self.assertEqual(worker_count(PARALLEL_MIN_BYTES - 1, 100), 1)
            self.assertGreaterEqual(worker_count(PARALLEL_MIN_BYTES, 100), 1)
            self.assertEqual(worker_count(PARALLEL_MIN_BYTES * 10, 1), 1)
        finally:
            if old is not None:
                os.environ['LVX_WORKERS'] = old


if __name__ == '__main__':
    unittest.main()
