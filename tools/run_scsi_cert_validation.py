"""Run each tests/test_*.py in its own process and record actual results.

Also export the nine generated case analyses. Does not change lvx/ or fixtures.
"""
import json
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.build_scsi_cert_cases import CASES
from lvx import export
from lvx.analyzer import Analyzer
from lvx.bundle import open_bundle


def main():
    out = ROOT / 'examples' / 'scsi-cert' / 'validation'
    out.mkdir(parents=True, exist_ok=True)
    case_rows = []
    for c in CASES:
        path = out.parent / 'bundles' / (c['id'] + '-' + c['slug'] + '.tgz')
        if not path.exists():
            case_rows.append(dict(id=c['id'], status='SKIPPED', reason='bundle not generated'))
            continue
        b = open_bundle(c['id'], str(path))
        try:
            result = Analyzer(b, issue=c['ticket'], anchor=c['epoch']).run()
        finally:
            b.close()
        for fmt in ('md', 'html'):
            body = export.render(result, fmt)[0]
            (out / (c['id'] + '-analysis.' + fmt)).write_text(body, encoding='utf-8')
        ranked = [dict(id=f['id'], score=f['score']) for f in result['findings']]
        top = ranked[0]['id'] if ranked else None
        ok = top in c['expect'] if c['expect'] else not ranked
        case_rows.append(dict(id=c['id'], status='PASS' if ok else 'FAIL', expected=c['expect'], actual_top=top, ranked=ranked))
    (out / 'case-results.json').write_text(json.dumps(case_rows, indent=2) + '\n', encoding='utf-8')
    results = []
    # test_all is included once, followed by every other test_*.py.
    paths = sorted((ROOT / 'tests').glob('test_*.py'))
    for path in paths:
        start = time.monotonic()
        timeout = 900 if path.name == 'test_vates.py' else 300
        try:
            proc = subprocess.run([sys.executable, str(path)], cwd=ROOT, capture_output=True,
                                  text=True, encoding='utf-8', errors='replace', timeout=timeout)
            output, code = proc.stdout + proc.stderr, proc.returncode
        except subprocess.TimeoutExpired as e:
            chunks = [v.decode('utf-8', errors='replace') if isinstance(v, bytes) else (v or '')
                      for v in (e.stdout, e.stderr)]
            output = ''.join(chunks) + '\nTIMED OUT after %d seconds\n' % timeout
            code = -1
        match = re.search(r'Ran (\d+) tests?', output)
        skip = re.search(r'skipped=(\d+)', output)
        failure = re.search(r'failures=(\d+)', output)
        errors = re.search(r'errors=(\d+)', output)
        row = dict(script='tests/' + path.name, exit_code=code, seconds=round(time.monotonic() - start, 2),
                   tests=int(match.group(1)) if match else None, skipped=int(skip.group(1)) if skip else 0,
                   failures=int(failure.group(1)) if failure else 0, errors=int(errors.group(1)) if errors else 0)
        results.append(row)
        (out / (path.stem + '.txt')).write_text(output, encoding='utf-8')
        (out / 'suite-results.json').write_text(json.dumps(results, indent=2) + '\n', encoding='utf-8')
        print(json.dumps(row), flush=True)
    return 1 if any(r['exit_code'] for r in results) else 0


if __name__ == '__main__':
    sys.exit(main())
