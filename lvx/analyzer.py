"""Targeted analysis: restrict to the incident window, strip noise, rank by issue relevance."""
import math
import os
import re
import time
from collections import Counter, deque
from concurrent.futures import ProcessPoolExecutor

from . import certs, kb, mce, packs, reports, scsi, vmtools, vtlog, vtoolbox
from .bundle import open_text, looks_binary
from .rules import R
from .timeparse import parse_ts, fmt_ts

# ----------------------------------------------------------------------------- levels
LEVEL_TOKEN = re.compile(r'\b(emerg|alert|crit(?:ical)?|fatal|panic|error|err|warn(?:ing)?|notice|info|verbose|debug|trace)\b', re.I)
LEVEL_MAP = {'emerg': 'critical', 'alert': 'critical', 'crit': 'critical', 'critical': 'critical',
             'fatal': 'critical', 'panic': 'critical', 'error': 'error', 'err': 'error',
             'warn': 'warning', 'warning': 'warning', 'notice': 'info', 'info': 'info',
             'verbose': 'debug', 'debug': 'debug', 'trace': 'debug'}
LEVEL_NUM = {'debug': 0, 'info': 1, 'unknown': 1, 'warning': 2, 'error': 3, 'critical': 4}
INFER = re.compile(r'\b(failed|failure|exception|cannot|unable to|timed out|timeout|lost|denied|refused|unreachable|abort(?:ed)?)\b', re.I)
ERR_RX = re.compile(r'\b(?:error|err|crit(?:ical)?|fatal|panic)\b', re.I)
BENIGN = re.compile(r'\b(0 errors?|no errors?|errors?[=:]\s*0\b|error_?count[=:]\s*0|without errors?|failed[=:]\s*0\b|failures?[=:]\s*0\b|errorcode[=:]\s*0\b|successfully)\b', re.I)


_B64_RUN = re.compile(r'[A-Za-z0-9+/]{60,}={0,2}')


def strip_blobs(line):
    """Blank long base64-looking runs so random payload text (e.g. traceSampleB64=...) cannot match a rule keyword.

    A run is only treated as a blob when it mixes upper case, lower case and digits, so long lower-case
    paths and identifiers are left alone.
    """
    if len(line) < 80:
        return line
    return _B64_RUN.sub(_blob_sub, line)


_DIGIT = re.compile(r'[0-9]')


def _blob_sub(m):
    s = m.group(0)          # only [A-Za-z0-9+/=], so the case checks below are exact
    return '<blob>' if (s != s.lower() and s != s.upper() and _DIGIT.search(s)) else s


def detect_level(line):
    m = LEVEL_TOKEN.search(line, 0, 150)
    if m:
        return LEVEL_MAP[m.group(1).lower()]
    if INFER.search(line, 0, 300):
        return 'warning'
    return 'unknown'      # no level token (syslog, vobd...): treated as info for noise, but rule hits count as strong


# ----------------------------------------------------------------------------- normalise
_PREFIX = re.compile(r'^\[?\d{4}-\d\d-\d\d[T ][\d:.,]+(?:Z|[+-]\d\d:?\d\d)?\]?:?\s*|^[A-Z][a-z]{2}\s+\d{1,2} [\d:]{8}\s*')
_NORM = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|0x[0-9a-f]+|\d+', re.I)
_CPU = re.compile(r'cpu\d+:\d+\)')


def normalise(line):
    s = _PREFIX.sub('', line, count=1)[:260]
    return _NORM.sub('#', _CPU.sub('', s)).strip()[:160]


# ----------------------------------------------------------------------------- issue topics
TOPIC_WORDS = {
    'storage': 'storage datastore disk lun scsi apd pdl vmfs san hba latency nfs iscsi multipath io slow volume paths datastores',
    'network': 'network nic vmnic link switch vlan mtu uplink packet ping connectivity vds dvs vmkernel',
    'host-connection': 'disconnect disconnected disconnects unresponsive responding "not responding" unreachable connection',
    'crash': 'crash crashed crashes psod purple panic reboot rebooted restart restarted core dump unexpected',
    'hardware': 'hardware dimm memory ecc cpu firmware bios fan psu power sel mce',
    'auth': 'login log-in logon sso sts authentication authenticate password credentials ldap active-directory ad domain token saml access',
    'certificate': 'certificate cert certs expired expiry ssl tls trust',
    'database': 'database db postgres vpostgres vcdb sql',
    'ha': 'ha fdm isolation isolated failover cluster drs partition',
    'vsan': 'vsan congestion',
    'memory': 'memory oom heap swap ballooning',
    'time': 'time ntp clock drift sync',
    'vm': 'vm vms virtual guest poweron power-on snapshot clone vmotion migrate migration backup consolidation deploy',
    'services': 'service services vpxd hostd vpxa 503 upstream unavailable start started stop stopped vmon ui client',
    'upgrade': 'upgrade update patch patching stage install installation',
    'dns': 'dns resolve resolution fqdn hostname',
    'disk-space': 'space full disk-full partition log-partition inode',
    'performance': 'slow slowness performance latency lag hang hung timeout',
    'backup': 'backup snapshot veeam consolidation',
}
_VATES_WORDS = {
    'storage': 'sr coalesce vdi pbd repository',
    'network': 'bond',
    'ha': 'fence fenced fencing xha pool master coordinator',
    'vm': 'xenmotion',
    'services': 'xapi toolstack xo-server',
    'upgrade': 'rpu yum xoa build',
    'backup': 'delta replication',
}
for _t, _w in _VATES_WORDS.items():
    TOPIC_WORDS[_t] = TOPIC_WORDS.get(_t, '') + ' ' + _w
STOP = set('the and for with from that this have has was were are not but when after before into than then them they their our out all any can could would should been being there here more some very just also over under about while which what who how why does did done'.split())


def issue_topics(issue):
    if not issue:
        return set(), set()
    low = issue.lower()
    words = set(re.findall(r'[a-z][a-z0-9\-/]{2,}', low))
    topics = set()
    for t, ws in TOPIC_WORDS.items():
        wl = set(w.strip('"') for w in ws.split())
        if words & wl or t in words:
            topics.add(t)
    for phrase, t in (('not responding', 'host-connection'), ('no healthy upstream', 'services'),
                      ('all paths down', 'storage'), ('purple screen', 'crash'), ('log in', 'auth'),
                      ('pool master', 'ha'), ('toolstack', 'services'), ('self-fence', 'ha')):
        if phrase in low:
            topics.add(t)
    return topics, set(w for w in words if len(w) > 3 and w not in STOP)


# ----------------------------------------------------------------------------- file selection
_LOGNAME = re.compile(r'(?:\.(?:log|out|err|all|txt)(?:\.\d+)?|\.log\.\d+|messages(?:-\d+)?|syslog(?:\.\d+)?|vmkernel|hostd|vpxa|fdm|vobd|vmkwarning|smlog(?:\.\d+)?)(?:\.gz)?$', re.I)
_SKIP_DIR = re.compile(r'(?:^|/)(?:commands|etc|proc|sys|usr|lib|bin|sbin|tdlog/cert|reconciled|python|configuration|schema)(?:/|$)', re.I)
_SKIP_NAME = re.compile(r'(?:gsstoolbox|toolbox-results|td[ _-]?log[ _-]?report|vates-?toolbox)', re.I)


def is_log_candidate(rel):
    low = rel.lower()
    if _SKIP_DIR.search(low) and '/log' not in low and not low.startswith('var/'):
        return False
    base = os.path.basename(low)
    if _SKIP_NAME.search(base) or vmtools.is_tool_log(low):   # vCert / VDT output is read as a report, not as a log
        return False
    return bool(_LOGNAME.search(base))


_XCP_RX = re.compile(r'xensource|smlog|xapi|xenopsd|xha(?:\.|-|/)|xcp-ng|xcpng|(?:^|/)xen/(?:hypervisor|xenstored)|xen-bugtool|squeezed')
_XO_RX = re.compile(r'xo-server|xo-web|xo-proxy|xen-?orchestra|xoa(?:-|\.|_|/)|xo_server|journalctl[-_.]?xo|xo/journalctl|xo-install|yarn')
VATES = packs.VATES_PRODUCTS


def classify_product(rel):
    low = rel.lower()
    if packs.enabled('vates'):
        if _XCP_RX.search(low):
            return 'xcpng'
        if _XO_RX.search(low):
            return 'xo'
    if re.search(r'vmkernel|vmkwarning|hostd|vpxa|fdm|vobd|esxupdate|storagerm|hostprofile|/var/run/log|nfcd|vmware\.log|shell\.log|vmksummary', low):
        return 'esxi'
    if re.search(r'vpxd|vmware-vpx|vmware-sso|vmdird|vsphere-ui|vmon|postgres|vmware-sts|sts/|lookupsvc|vapi|vpxd-svcs|envoy|rhttpproxy|vsan-health|eam|content-library|certificate-manager|vmafdd|vmcad', low):
        return 'vcenter'
    return 'unknown'


def tail_ts(path, year):
    """Cheap newest-timestamp probe for plain files (reads the last 64 KiB)."""
    try:
        with open(path, 'rb') as f:
            f.seek(0, 2)
            sz = f.tell()
            f.seek(max(0, sz - 65536))
            data = f.read().decode('utf-8', 'replace')
    except OSError:
        return None
    for line in reversed(data.splitlines()):
        ts = parse_ts(line, year)
        if ts:
            return ts
    return None


def _head_ts(path, year):
    try:
        with open(path, 'rt', encoding='utf-8', errors='replace') as f:
            for i, line in enumerate(f):
                ts = parse_ts(line, year)
                if ts:
                    return ts
                if i > 200:
                    break
    except OSError:
        pass
    return None


# ----------------------------------------------------------------------------- analysis
SEV_BASE = {'critical': 38, 'high': 28, 'medium': 18, 'low': 8}
GEN_BASE = {'critical': 26, 'error': 14, 'warning': 3}
MAX_GENERIC = 4000


class Finding:
    __slots__ = ('rule', 'key', 'strong', 'weak', 'first', 'last', 'nearest', 'files', 'buckets',
                 'variants', 'head', 'tail', 'level_max')

    def __init__(self, rule, key):
        self.rule, self.key = rule, key
        self.strong = self.weak = 0
        self.first = self.last = None
        self.nearest = 1 << 60
        self.files = Counter()
        self.buckets = Counter()
        self.variants = {}
        self.head, self.tail = [], deque(maxlen=2)
        self.level_max = 'info'


# Variants kept per finding per file while scanning; the merged finding keeps the first MAX_VARIANTS.
MAX_VARIANTS = 40
FILE_VARIANTS = 5000
# Bundles smaller than this are scanned in-process: starting worker processes costs more than it saves.
PARALLEL_MIN_BYTES = 64 << 20
MAX_WORKERS = 8


class _FileScan:
    """Scans ONE log file into its own findings/stats, so files can be scanned in any process and
    merged afterwards in file order (see Analyzer._merge) with the same result as a serial pass."""

    def __init__(self, cfg):
        self.bundle = cfg['bundle']
        self.anchor, self.start, self.end = cfg['anchor'], cfg['start'], cfg['end']
        self.ref_ts, self.nb, self.bsize = cfg['ref_ts'], cfg['nb'], cfg['bsize']
        self.min_level = cfg['min_level']
        self.stats = Counter()
        self.findings = {}
        self.generic = {}
        self.timeline = {}
        self.skipped = []

    def _bucket(self, ts):
        i = int((ts - self.start) // self.bsize)
        return min(max(i, 0), self.nb - 1)

    def part(self):
        for f in self.findings.values():
            f.rule = None           # looked up again by id when merged; keeps the hand-over small
        return self.stats, self.findings, self.generic, self.timeline, self.skipped

    def scan(self, rel, rules):
        full = self.bundle.resolve(rel)
        if looks_binary(full):
            self.skipped.append((rel, 'binary'))
            return
        year = time.gmtime(self.anchor).tm_year
        if not rel.lower().endswith('.gz'):
            head = _head_ts(full, year)
            tail = tail_ts(full, year)
            if head and tail and (tail < self.start or head > self.end):
                self.stats['files_outside_window'] += 1
                self.stats['bytes_skipped_outside_window'] += os.path.getsize(full)
                return
        # the per-rule file filter depends only on the file name: decide it once, not per line
        rules = [(r, r['kws'], r['rx'].search) for r in rules if r['files'] is None or r['files'].search(rel)]
        prev_ts, prev_level = None, 'info'
        ctx = deque(maxlen=2)
        dated = 0
        first_lines = 0
        s_total = s_dated = s_win = s_out = s_err_out = 0
        minlv = LEVEL_NUM[self.min_level]
        start, end = self.start, self.end
        ref = self.ref_ts
        benign_rx, err_rx = BENIGN.search, ERR_RX.search
        timeline = self.timeline
        try:
            for lineno, line in enumerate(open_text(full), 1):
                s_total += 1
                if not line:
                    continue
                ts = parse_ts(line, year)
                cont = False
                if ts is not None:
                    if ts > ref:                    # year-less syslog from the previous year
                        ts = parse_ts(line, year - 1) or ts
                    dated += 1
                    s_dated += 1
                    if ts < start or ts > end:
                        s_out += 1
                        if err_rx(line, 0, 150):
                            s_err_out += 1
                        prev_ts, prev_level = ts, 'info'
                        ctx.append(line)
                        continue
                    level = detect_level(line)
                else:
                    first_lines += 1
                    if prev_ts is None:
                        if first_lines > 300 and dated == 0:
                            self.skipped.append((rel, 'undated'))
                            self.stats['lines_total'] += s_total
                            return
                        continue
                    ts, level, cont = prev_ts, prev_level, True
                prev_ts, prev_level = ts, level
                if cont and (ts < start or ts > end):
                    s_out += 1
                    continue
                s_win += 1
                lnum = LEVEL_NUM[level]
                line = strip_blobs(line)
                low = line.lower()
                hit = False
                key = None
                # every BENIGN alternative contains one of these literals, so the regex only runs when it can match
                benign = (('error' in low or 'fail' in low or 'successfully' in low or not line.isascii())
                          and benign_rx(line) is not None)
                if not benign:
                    for r, kws, rx in rules:
                        for kw in kws:
                            if kw in low:
                                break
                        else:
                            continue
                        if rx(line):
                            hit = True
                            if key is None:
                                key = normalise(line)
                            self._hit_rule(r, rel, lineno, ts, line, level, ctx, key)
                if lnum >= 2:
                    b = self._bucket(ts)
                    tl = timeline.get(b)
                    if tl is None:
                        tl = timeline[b] = Counter()
                    if not cont:
                        tl[level] += 1
                if not hit and lnum >= minlv and not cont and not benign:
                    self._hit_generic(rel, lineno, ts, line, level, ctx, normalise(line))
                ctx.append(line)
        finally:
            # out-of-window counters are kept even when a file fails part-way, as before
            if s_out:
                self.stats['lines_outside_window'] += s_out
            if s_err_out:
                self.stats['errors_outside_window'] += s_err_out
        st = self.stats
        st['lines_total'] += s_total
        st['lines_dated'] += s_dated
        st['lines_in_window'] += s_win
        st['files_scanned'] += 1
        if dated == 0:
            self.skipped.append((rel, 'undated'))

    def _touch(self, f, rel, ts, line, lineno, level, ctx, strong, key):
        if strong:
            f.strong += 1
        else:
            f.weak += 1
        if f.first is None or ts < f.first:
            f.first = ts
        if f.last is None or ts > f.last:
            f.last = ts
        d = abs(ts - self.anchor)
        if d < f.nearest and strong:
            f.nearest = d
        f.files[rel] += 1
        f.buckets[self._bucket(ts)] += 1
        if LEVEL_NUM[level] > LEVEL_NUM[f.level_max]:
            f.level_max = level
        v = f.variants.get(key)
        if v is None:
            if len(f.variants) < FILE_VARIANTS:
                f.variants[key] = [1, rel, lineno]
        else:
            v[0] += 1
        if len(f.head) < 3:
            f.head.append((rel, lineno, ts, line, list(ctx)))
        else:
            f.tail.append((rel, lineno, ts, line, ()))

    def _hit_rule(self, r, rel, lineno, ts, line, level, ctx, key):
        f = self.findings.get(r['id'])
        if f is None:
            f = self.findings[r['id']] = Finding(r, r['id'])
        strong = LEVEL_NUM[level] >= 2 or level == 'unknown' or r['any_level']
        self._touch(f, rel, ts, line, lineno, level, ctx, strong, key)

    def _hit_generic(self, rel, lineno, ts, line, level, ctx, key):
        f = self.generic.get(key)
        if f is None:
            if len(self.generic) >= MAX_GENERIC:
                self.stats['generic_dropped'] += 1
                return
            f = self.generic[key] = Finding(None, key)
        self._touch(f, rel, ts, line, lineno, level, ctx, True, key)


def _applicable(rules, products, prod_groups=None):
    """Rules that can apply to a file of these products (main's pack-aware selection, usable in worker processes)."""
    groups = {packs.group(p) for p in products if p != 'unknown'}
    out = []
    for r in rules:
        g = packs.group(r['product'])
        if 'unknown' in products:         # unlabelled file (kern.log, messages...): rules of the pack(s) whose products the bundle contains
            if g in (prod_groups or ('vmware', 'vates')):
                out.append(r)
        elif g == 'vates':                # every Vates rule applies to any XCP-ng / XO file
            if 'vates' in groups:
                out.append(r)
        elif r['product'] == 'both' and 'vmware' in groups or r['product'] in products:
            out.append(r)
    return out


def _scan_file(cfg, rel):
    fs = _FileScan(cfg)
    try:
        fs.scan(rel, _applicable(cfg['rules'], {classify_product(rel)} | cfg['prod_set'], cfg.get('prod_groups')))
    except Exception as ex:   # never let one bad file abort the case
        fs.skipped.append((rel, 'error: %s' % ex))
    return fs.part()


_WORKER_CFG = None


def _worker_init(cfg):
    global _WORKER_CFG
    _WORKER_CFG = cfg


def _worker_scan(rel):
    return _scan_file(_WORKER_CFG, rel)


def worker_count(total_bytes, n_files):
    """Processes to scan with. LVX_WORKERS=1 forces a single process; LVX_WORKERS=N overrides the default."""
    env = os.environ.get('LVX_WORKERS', '').strip()
    if env.isdigit() and int(env) > 0:
        n = int(env)
    elif total_bytes < PARALLEL_MIN_BYTES:
        return 1
    else:
        n = min(os.cpu_count() or 1, MAX_WORKERS)
    return max(1, min(n, n_files))


class Analyzer:
    def __init__(self, bundle, issue='', anchor=None, before_s=24 * 3600, after_s=3 * 3600,
                 min_level='warning', progress=None, extra_rules=None):
        self.bundle = bundle
        self.issue = issue or ''
        self.anchor_user = anchor
        self.before_s, self.after_s = before_s, after_s
        self.min_level = min_level
        self.progress = progress or (lambda *_: None)
        self.rules = list(R) + list(extra_rules or [])
        self.topics, self.tokens = issue_topics(self.issue)
        self.stats = Counter()
        self.findings = {}
        self.generic = {}
        self.timeline = {}
        self.skipped = []
        self.workers = 1

    # ---- scan helpers
    def _applicable(self, products):
        return _applicable(self.rules, products, getattr(self, '_prod_groups', None))

    def _bucket(self, ts):
        i = int((ts - self.start) // self.bsize)
        return min(max(i, 0), self.nb - 1)

    def run(self):
        t0 = time.time()
        files = [e for e in self.bundle.list_files()]
        cand = [e for e in files if is_log_candidate(e['path'])]
        report_files = [e for e in files if e['path'].lower().endswith(('.txt', '.pdf')) and _SKIP_NAME.search(os.path.basename(e['path']))]
        products = Counter(classify_product(e['path']) for e in cand)
        prod_set = set(p for p in products if p != 'unknown')
        self.products = sorted(prod_set) or ['unknown']
        self._prod_groups = {packs.group(p) for p in prod_set}

        # reference year + auto anchor from file tails
        tails = []
        for e in cand:
            if not e['path'].lower().endswith('.gz'):
                ts = tail_ts(self.bundle.resolve(e['path']), None)      # ISO-only tails are reliable for year inference
                if ts:
                    tails.append(ts)
        # ISO-only tails are reliable for year inference
        now_year = time.gmtime().tm_year
        if tails:
            ref_year = time.gmtime(max(tails)).tm_year
        elif self.anchor_user:
            ref_year = time.gmtime(self.anchor_user).tm_year      # syslog-only bundles (XCP-ng): year-less lines take the incident's year
        else:
            ref_year = now_year
        tails = []
        for e in cand:
            if not e['path'].lower().endswith('.gz'):
                ts = tail_ts(self.bundle.resolve(e['path']), ref_year)
                if ts and ts > time.time() + 86400 and not self.anchor_user:
                    ts = tail_ts(self.bundle.resolve(e['path']), ref_year - 1) or ts      # year-less December log read in January
                if ts:
                    tails.append(ts)
        tails.sort()
        if self.anchor_user:
            self.anchor = self.anchor_user
            self.anchor_source = 'user'
        elif tails:
            self.anchor = tails[int(0.9 * (len(tails) - 1))]
            self.anchor_source = 'auto (newest operational log timestamp)'
        else:
            self.anchor = int(time.time())
            self.anchor_source = 'none (no dated logs found)'
        self.start = self.anchor - self.before_s
        self.end = self.anchor + (self.after_s if self.anchor_user else min(self.after_s, 3600))
        self.nb = 60
        self.bsize = max(60, (self.end - self.start) // self.nb + 1)
        self.ref_ts = (max(tails) if tails else self.anchor) + 86400
        self.ref_year = ref_year
        self._prod_set = prod_set

        self._scan_all(cand, prod_set)
        reps = []
        for e in report_files:
            try:
                rep = reports.parse_report_file(self.bundle.resolve(e['path']), self.start, self.end)
                if rep:
                    reps.append(rep)
            except Exception as ex:
                self.skipped.append((e['path'], 'report: %s' % ex))
        for e in files:                               # vCert log / VDT reports collected into vc-support by their manifests
            if vmtools.is_tool_log(e['path']):
                try:
                    rep = vmtools.parse_file(self.bundle.resolve(e['path']), e['path'])
                    rep['win_start'] = self.start
                    reps.append(rep)
                except Exception as ex:
                    self.skipped.append((e['path'], 'tool log: %s' % ex))
        try:
            reps += self._vates_reports(files, cand)
        except Exception as ex:                       # the extra reports are a bonus: never let them break the analysis
            self.skipped.append(('vates reports', 'error: %s' % ex))
        self.progress(0.95, 'Ranking')
        out = self._build(reps, cand, files)
        out['stats']['seconds'] = round(time.time() - t0, 2)
        out['stats']['workers'] = self.workers
        self.progress(1.0, 'Done')
        return out

    def _vates_reports(self, files, cand):
        """Vates Toolbox (health modules from commands/ output, one per host / appliance) + VTLog (signature history over the whole bundle)."""
        if not packs.enabled('vates'):
            return []
        has_vates = any(packs.group(p) == 'vates' for p in self._prod_set)
        tb = vtoolbox.from_bundle(self.bundle, files, ref=self.anchor) if has_vates else []
        if not has_vates and not tb:
            return []
        plain = [(e['path'], self.bundle.resolve(e['path'])) for e in cand if not e['path'].lower().endswith('.gz') and not _SKIP_NAME.search(os.path.basename(e['path']))]
        vt = vtlog.scan(plain, lambda rel: [r for r in self._applicable({classify_product(rel)} | self._prod_set) if packs.group(r['product']) == 'vates'],
                        self.ref_year, self.start, self.end)
        vt['sections']['certificates'] = vtlog.certificates(tb)
        return tb + ([vt] if vt['sections']['signatures'] or vt['sections']['certificates'] else [])

    # ---- scanning: one _FileScan per file, merged here in file order
    def _scan_all(self, cand, prod_set):
        cfg = dict(bundle=self.bundle, anchor=self.anchor, start=self.start, end=self.end, ref_ts=self.ref_ts,
                   nb=self.nb, bsize=self.bsize, min_level=self.min_level, rules=self.rules, prod_set=prod_set,
                   prod_groups=getattr(self, '_prod_groups', None))
        self._rule_by_id = {r['id']: r for r in self.rules}
        rels = [e['path'] for e in cand]
        n = len(rels)
        done = 0
        self.workers = worker_count(sum(e['size'] for e in cand), n)
        if self.workers > 1:
            try:
                with ProcessPoolExecutor(max_workers=self.workers, initializer=_worker_init, initargs=(cfg,)) as pool:
                    # results come back in file order, so the merge is identical to a serial scan
                    for part in pool.map(_worker_scan, rels):
                        self.progress(done / max(n, 1) * 0.9, 'Scanning %s' % rels[done])
                        self._merge(part)
                        done += 1
            except Exception:       # no worker processes available here: finish the rest in this process
                self.workers = 1
        for rel in rels[done:]:
            self.progress(done / max(n, 1) * 0.9, 'Scanning %s' % rel)
            self._merge(_scan_file(cfg, rel))
            done += 1

    def _merge(self, part):
        stats, findings, generic, timeline, skipped = part
        self.stats.update(stats)
        self.skipped.extend(skipped)
        for b, c in timeline.items():
            tl = self.timeline.get(b)
            if tl is None:
                self.timeline[b] = c
            else:
                tl.update(c)
        for rid, pf in findings.items():
            f = self.findings.get(rid)
            if f is None:
                f = self.findings[rid] = Finding(self._rule_by_id[rid], rid)
            self._merge_finding(f, pf)
        for key, pf in generic.items():
            f = self.generic.get(key)
            if f is None:
                if len(self.generic) >= MAX_GENERIC:
                    self.stats['generic_dropped'] += pf.strong + pf.weak
                    continue
                f = self.generic[key] = Finding(None, key)
            self._merge_finding(f, pf)

    @staticmethod
    def _merge_finding(f, pf):
        f.strong += pf.strong
        f.weak += pf.weak
        if pf.first is not None and (f.first is None or pf.first < f.first):
            f.first = pf.first
        if pf.last is not None and (f.last is None or pf.last > f.last):
            f.last = pf.last
        if pf.nearest < f.nearest:
            f.nearest = pf.nearest
        f.files.update(pf.files)
        f.buckets.update(pf.buckets)
        if LEVEL_NUM[pf.level_max] > LEVEL_NUM[f.level_max]:
            f.level_max = pf.level_max
        for k, v in pf.variants.items():
            g = f.variants.get(k)
            if g is None:
                if len(f.variants) < MAX_VARIANTS:
                    f.variants[k] = v
            else:
                g[0] += v[0]
        # samples: the first 3 hits overall keep their context, the last 2 of the rest are the tail
        rest = pf.head
        room = 3 - len(f.head)
        if room > 0:
            f.head.extend(pf.head[:room])
            rest = pf.head[room:]
        for a, b, c, d, _ctx in rest:
            f.tail.append((a, b, c, d, ()))
        f.tail.extend(pf.tail)

    # ---- point-in-time command output (df/vdf): not time-windowed, shown as supporting evidence
    _DF_LINE = re.compile(r'(\d{2,3})%\s+(/\S*)\s*$')
    _DF_NAME = re.compile(r'(?:^|/)(?:df|vdf|diskfree|disk_?free|disk_?space)[^/]*$', re.I)
    _DF_SKIP = re.compile(r'^/(?:dev|sys|proc|run|snap|boot/efi)(?:/|$)')

    def _is_vates_file(self, rel):
        """A df / command-output file counts as XCP-ng/XO when its path says so, or when it is unlabelled and the whole bundle is Vates."""
        p = classify_product(rel)
        return p in VATES or (p == 'unknown' and packs.vendor(None, getattr(self, 'products', ())) == 'vates')

    def _snapshots(self, files):
        found = []
        for e in files:
            rel = e['path']
            if not self._DF_NAME.search(rel) or e.get('size', 0) > 2_000_000:
                continue
            try:
                with open(self.bundle.resolve(rel), 'r', encoding='utf-8', errors='replace') as fh:
                    for n, line in enumerate(fh, 1):
                        m = self._DF_LINE.search(line)
                        if m and int(m.group(1)) >= (75 if self._is_vates_file(rel) else 95) and not self._DF_SKIP.match(m.group(2)):
                            found.append((rel, n, line.rstrip('\n')[:300], int(m.group(1)), m.group(2)))
            except OSError:
                continue
        return found

    def _snapshot_findings(self, found, corroborated):
        if not found:
            return []
        out = []
        vf = [f for f in found if self._is_vates_file(f[0])]
        mf = [f for f in found if not self._is_vates_file(f[0])]
        rel = 25 if 'disk-space' in self.topics else 0
        if mf:
            score = round(SEV_BASE['high'] + 20 + (10 if corroborated else 0) + rel, 1)
            mounts = ', '.join(sorted({'%s (%d%%)' % (m, p) for _r, _n, _l, p, m in mf}))
            out.append(self._snap_dict('snap.fs_full', 'Filesystem at/over 95%% in df output: %s' % mounts, 'high', score, rel, corroborated, mf,
                       'Captured when the bundle was collected, so it shows the state at collection time, not necessarily at the incident. A full /storage/seat, /storage/db or / stops vpostgres/vpxd and aborts upgrade imports; grow the disk or purge, then retry.',
                       'VCSA /storage/seat full increase VMDK'))
        if vf:
            crit = [f for f in vf if f[3] >= 95]
            use = crit or vf
            full = bool(crit)
            score = round(SEV_BASE['high' if full else 'medium'] + (20 if full else 10) + (10 if corroborated else 0) + rel, 1)
            mounts = ', '.join(sorted({'%s (%d%%)' % (m, p) for _r, _n, _l, p, m in use}))
            out.append(self._snap_dict(
                'snap.fs_full' if full else 'snap.fs_high',
                ('Filesystem at/over 95%% in df output: %s' if full else 'Filesystem at/over 75%% in df output (early warning): %s') % mounts,
                'high' if full else 'medium', score, rel, corroborated, use,
                'Captured when the bundle was collected, so it shows the state at collection time, not necessarily at the incident. '
                + ('A full / or /var/log on an XCP-ng host (or on the XO appliance) stops xapi, yum and logging; free space (du -xh /var/log | sort -h | tail), then restart the toolstack or reboot the host if xapi does not recover.' if full else
                   'Not full yet, but dom0 filesystems this busy leave little room for logs, updates and snapshots; find what is growing (du -xh /var/log | sort -h | tail) before it reaches 95%.'),
                'XCP-ng /var/log full dom0 disk usage control domain'))
        return out

    def _cert_findings(self, files):
        """Certificates found in the bundle: expired, expiring within 30 days, or hostname (PNID) missing from the SAN."""
        try:
            host, found = certs.scan(self.bundle, files, self.anchor)
        except Exception:
            return []
        self.cert_inventory = dict(hostname=host, certificates=[{k: v for k, v in c.items() if k != 'not_after'} for c in found])
        rel = 25 if 'certificate' in self.topics else 0
        corroborated = any(f.rule['id'] in ('esx.cert', 'vc.cert_expired_svc') for f in self.findings.values())
        out = []

        def row(c):
            return (c['file'], 1, '%s | issuer %s | expires %s (%d days) | SAN: %s' % (
                c['cn'] or '(no CN)', c['issuer'] or '?', c['not_after_iso'], c['days_left'], ', '.join(c['san'][:6]) or 'none'), 0, '')

        groups = [
            ('cert.expired', 'expired', 'critical', 25, 'Certificate already expired at the incident time: %s',
             'An expired certificate (Machine SSL, solution user, STS signing, ESXi host or a trusted root) breaks logins, vpxd/vsphere-ui start and host connections. '
             'Confirm on the live system (for-loop over vecs-cli entry list, or openssl x509 -enddate), then renew with Certificate Manager or Broadcom\'s vCert tool after a snapshot/backup of every vCenter in the SSO domain.',
             'vCenter expired certificate vecs-cli vCert replace'),
            ('cert.expiring', 'expiring', 'high', 10, 'Certificate expires within 30 days: %s',
             'Not broken yet, but it will be soon. Plan the renewal now (Certificate Manager / vCert) so it does not become a P1; note that vCenter 8.0 U3h+ auto-renews VMCA-issued Machine SSL 5 days before expiry when the mode is vmca.',
             'vCenter certificate expiring renew Machine SSL'),
        ]
        for fid, status, sev, bump, title, advice, search in groups:
            use = [c for c in found if c['status'] == status]
            if not use:
                continue
            names = ', '.join(sorted({'%s (%dd)' % (c['cn'] or '?', c['days_left']) for c in use}))[:200]
            d = self._snap_dict(fid, title % names, sev, round(SEV_BASE[sev] + bump + (10 if corroborated else 0) + rel, 1),
                                rel, corroborated, [row(c) for c in use], advice, search)
            d.update(topics=['certificate'], source='certificates in bundle')
            out.append(d)
        miss = [c for c in found if c['pnid_missing']]
        if miss:
            d = self._snap_dict('cert.pnid_missing', 'Hostname (PNID) %s not in the certificate SAN: %s' % (host, ', '.join(sorted({c['cn'] or '?' for c in miss}))[:150]),
                                'high', round(SEV_BASE['high'] + (10 if corroborated else 0) + rel, 1), rel, corroborated, [row(c) for c in miss],
                                'The system hostname (PNID) is missing from the Subject Alternative Name. Clients, ESXi hosts and upgrades reject such certificates. '
                                'Re-issue the Machine SSL certificate with the FQDN in the SAN. Hostname read from the bundle (etc/hostname): verify the real PNID on the appliance first.',
                                'vCenter Machine SSL certificate PNID not in SAN')
            d.update(topics=['certificate'], source='certificates in bundle')
            out.append(d)
        return out

    def _snap_dict(self, fid, title, severity, score, rel, corroborated, use, advice, search):
        return dict(
            id=fid, title=title, source='command output', kind='snapshot',
            severity=severity, score=score, relevance=rel, confidence='high' if corroborated else 'medium', chronic=False, advisory=False,
            count=len(use), strong=len(use), weak=0, first_seen='snapshot (no timestamp)', last_seen='snapshot (no timestamp)',
            nearest_to_anchor_s=None, topics=['disk-space'], advice=advice, kb=None, search=search,
            files=[dict(file=r, count=1) for r in sorted({f[0] for f in use})][:5], variants=[],
            samples=[dict(file=r, line=n, ts='snapshot', text=l, context=[]) for r, n, l, _p, _m in use[:3]],
            spark=[0] * self.nb, _first=0)

    def _relevance(self, topics, text):
        rel = 0.0
        if self.topics and topics and (self.topics & set(topics)):
            rel += 25
        if self.tokens:
            hits = sum(1 for t in self.tokens if t in text)
            rel += min(10, hits * 4)
        return rel

    def _score(self, f, base, topics, text):
        n = f.strong + 0.5 * f.weak
        advisory = f.rule is not None and f.rule['any_level']
        cnt = min(3.0 if advisory else 14.0, 3.2 * math.log2(1 + n))
        span = max(self.end - self.start, 1)
        prox = 20.0 * math.exp(-min(f.nearest, 1 << 40) / max(1800.0, 0.35 * span)) if (f.strong and not advisory) else 4.0
        rel = self._relevance(topics, text)
        return min(100.0, base + cnt + prox + rel), rel

    def _finding_dict(self, f, generic=False):
        samples = [dict(file=a, line=b, ts=fmt_ts(c), text=d[:500], context=[x[:300] for x in e])
                   for a, b, c, d, e in list(f.head) + list(f.tail)]
        variants = sorted(f.variants.items(), key=lambda kv: -kv[1][0])[:5]
        text = ' '.join(s['text'].lower() for s in samples) + ' ' + ' '.join(k.lower() for k, _ in variants)
        if generic:
            base = GEN_BASE.get(f.level_max, 3)
            topics = []
            title = f.key if len(f.key) < 140 else f.key[:137] + '...'
            r = None
        else:
            r = f.rule
            base = SEV_BASE[r['severity']]
            topics = r['topics']
            title = r['title']
            text += ' ' + r['title'].lower() + ' ' + ' '.join(topics)
        score, rel = self._score(f, base, topics, text)
        nz = sorted(v for v in f.buckets.values() if v)
        chronic = (f.strong + f.weak) >= 20 and len(nz) >= 0.7 * self.nb and nz[-1] <= 3 * nz[len(nz) // 2]
        if chronic:                     # steady drip across the whole window = background, not the incident
            score *= 0.5 if generic else 0.7
        if not generic and f.strong == 0 and r['severity'] in ('medium', 'low'):
            return None
        scsi_decoded = scsi.decode_many([s['text'] for s in samples]) if 'h:0x' in text else []
        return dict(
            id=('gen.' if generic else '') + f.key[:60], title=title, source='logs',
            scsi=scsi_decoded,
            mce=mce.decode_many([s['text'] for s in samples]) if 'mce:' in text and 'status=0x' in text else [],
            kind='pattern' if generic else 'rule',
            severity=(f.level_max if generic else r['severity']),
            score=round(score, 1), relevance=round(rel, 1),
            confidence='high' if score >= 65 and not chronic else 'medium' if score >= 40 else 'low',
            chronic=chronic, advisory=bool(not generic and r['any_level']),
            count=f.strong + f.weak, strong=f.strong, weak=f.weak,
            first_seen=fmt_ts(f.first), last_seen=fmt_ts(f.last),
            nearest_to_anchor_s=None if f.nearest >= 1 << 59 else int(f.nearest),
            topics=topics, advice=None if generic else r['advice'],
            kb=None if generic else r['kb'], search=None if generic else r['search'],
            files=[dict(file=k, count=c) for k, c in f.files.most_common(5)],
            variants=[dict(message=k, count=v[0], file=v[1], line=v[2]) for k, v in variants],
            samples=samples,
            spark=[f.buckets.get(i, 0) for i in range(self.nb)],
            _first=f.first or 0)


    def _attach_kb(self, d):
        if d['kind'] == 'rule':
            text = ' '.join([d['title']] + [s['text'] for s in d['samples']] + [v['message'] for v in d['variants']])
            r = kb.research(d['id'], text, d.get('search'))
        elif d['kind'] == 'snapshot' and d['id'].startswith('cert.'):
            text = ' '.join([d['title']] + [s['text'] for s in d['samples']])
            r = kb.research('vc.cert_expired_svc' if d['id'] != 'cert.pnid_missing' else 'esx.cert', text, d.get('search'))
        elif d['kind'] == 'snapshot':
            text = ' '.join([d['title']] + [s['text'] for s in d['samples']])
            r = kb.research('xcp.host_disk_full' if any(self._is_vates_file(f['file']) for f in d['files']) else 'vc.disk_full', text, d.get('search'))
        else:
            r = kb.research(None, '', d['title'][:100], kind='generic', vendor=packs.vendor(None, self.products))
        d['kb_research'] = r

    @staticmethod
    def _link_symptoms(items):
        """A downstream symptom (503, service down) that starts shortly AFTER a stronger cause ranks just below it."""
        by_id = {r['id']: r for r in R}
        for _pass in range(3):                # chains (SR full -> coalesce stuck -> VM fails) settle in a few passes
            for d in items:                   # early warning that explains a later failure ranks above it
                rf = by_id.get(d['id'], {}).get('root_for') if d['kind'] == 'rule' else None
                if rf and d['_first']:
                    later = [t for t in items if t['kind'] == 'rule' and t['id'] in rf and t['_first'] >= d['_first']]
                    if later:
                        t = max(later, key=lambda t: t['score'])
                        d['score'] = round(max(d['score'], t['score'] + 1.5), 1)
                        d['root_of'] = t['title']
        # Evidence that explains a symptom regardless of timing (certificates carry no timestamp):
        #  * a broken certificate in the bundle (expired, hostname/PNID not in SAN) is the cause of certificate-type failures
        #  * a decoded SCSI 'thin LUN out of space' (DATA PROTECT 0x27/0x07) is the cause of 'datastore full' / paused VMs
        cert_symptoms = ('vc.host_disc', 'esx.cert', 'vc.503', 'vc.sso', 'vc.service_down')
        for d in items:
            if d['id'] in ('cert.expired', 'cert.pnid_missing'):
                later = [t for t in items if t['kind'] == 'rule' and t['id'] in cert_symptoms]
            elif d['id'] == 'esx.scsi_sense' and any(x.get('sense') and (x['sense']['asc'], x['sense']['ascq']) == ('0x27', '0x7') for x in d.get('scsi') or []):
                later = [t for t in items if t['kind'] == 'rule' and t['id'] == 'esx.datastore_full']
            else:
                continue
            if later:
                t = max(later, key=lambda t: t['score'])
                if t['score'] >= d['score']:
                    d['score'] = round(t['score'] + 1.5, 1)
                    d['root_of'] = t['title']
        causes = [d for d in items if d['kind'] == 'rule' and not by_id.get(d['id'], {}).get('symptom')
                  and d['severity'] in ('critical', 'high') and d['score'] >= 40 and not d['chronic'] and d['_first']]
        for s in items:
            if s['kind'] != 'rule' or not by_id.get(s['id'], {}).get('symptom') or not s['_first']:
                continue
            pre = [c for c in causes if 0 <= s['_first'] - c['_first'] <= 1800]
            if pre:
                c = max(pre, key=lambda c: c['score'])
                s['score'] = round(min(s['score'], c['score'] - 1), 1)
                s['symptom_of'] = c['title']

    def _build(self, reps, cand, files=()):
        items, advisories = [], []
        for f in self.findings.values():
            d = self._finding_dict(f)
            if d:
                (advisories if d['advisory'] else items).append(d)
        gen = []
        for f in self.generic.values():
            d = self._finding_dict(f, generic=True)
            if d:
                gen.append(d)
        gen.sort(key=lambda d: -d['score'])
        keep_gen = [g for g in gen if g['severity'] in ('critical', 'error')][:15] + \
                   [g for g in gen if g['severity'] == 'warning'][:10]
        items += keep_gen
        corroborated = any('disk-space' in (d.get('topics') or []) and d['kind'] == 'rule' for d in items)
        items += self._snapshot_findings(self._snapshots(files), corroborated)
        items += self._cert_findings(files)
        self._link_symptoms(items)
        # reports
        report_out, rep_items = [], []
        for rep in reps:
            report_out.append(rep)
            for rf in reports.report_findings(rep):
                if rf['stale']:
                    rf['score'] = 5.0
                else:
                    topics = set(rf['topics'])
                    # map toolbox plugin spaces onto topics
                    sp = {'storage': 'storage', 'host': 'hardware', 'ha': 'ha', 'vsan': 'vsan', 'vm': 'vm', 'services': 'services', 'security': 'auth'}
                    mapped = {sp.get(t, t) for t in topics}
                    rel = 25 if (mapped & self.topics) else 0
                    rf['score'] = round(SEV_BASE[rf['severity']] + 12 + rel, 1)
                rf['confidence'] = 'low' if rf['stale'] else ('high' if rf['score'] >= 65 else 'medium')
                rep_items.append(rf)
        items.sort(key=lambda d: (-d['score'], d['_first']))
        for d in items + advisories:
            self._attach_kb(d)
        for rf in rep_items:
            if rf.get('rule'):                        # Vates Toolbox / VTLog items carry the rule they relate to: attach the Vates KB research
                rf['kb_research'] = kb.research(rf['rule'], rf['title'] + ' ' + (rf.get('detail') or ''), None)
            elif rf['source'] in (vtoolbox.BRAND, vtlog.BRAND):
                rf['kb_research'] = kb.research(None, '', None, kind='generic', vendor='vates')
            else:
                rf['kb_research'] = kb.research(None, '', report_kb=rf.get('kb'), kind='report')
        for d in items:
            d.pop('_first', None)
        # timeline
        tl = []
        for i in range(self.nb):
            c = self.timeline.get(i, Counter())
            tl.append(dict(t=fmt_ts(self.start + i * self.bsize), error=c.get('error', 0) + c.get('critical', 0),
                           warning=c.get('warning', 0)))
        seq = sorted([d for d in items if d['kind'] == 'rule' and d['first_seen']], key=lambda d: d['first_seen'])[:12]
        sequence = [dict(time=d['first_seen'], title=d['title'], id=d['id'], score=d['score']) for d in seq]
        st = dict(self.stats)
        st.setdefault('errors_outside_window', 0)
        st['files_candidate'] = len(cand)
        st['generic_clusters'] = len(self.generic)
        return dict(
            bundle=self.bundle.display, products=self.products,
            issue=self.issue, issue_topics=sorted(self.topics),
            window=dict(start=fmt_ts(self.start), end=fmt_ts(self.end), anchor=fmt_ts(self.anchor),
                        anchor_source=self.anchor_source, before_h=round(self.before_s / 3600, 2),
                        after_h=round(self.after_s / 3600, 2)),
            stats=st, findings=items, advisories=advisories, report_findings=sorted(rep_items, key=lambda d: -d['score']),
            reports=report_out, timeline=dict(bucket_s=int(self.bsize), buckets=tl),
            certificates=getattr(self, 'cert_inventory', None),
            sequence=sequence, skipped=self.skipped[:50], kb_library=kb.library_info(packs.vendor(None, self.products)))


def analyze(bundle, **kw):
    return Analyzer(bundle, **kw).run()
