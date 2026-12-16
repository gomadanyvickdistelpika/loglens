"""Build nine synthetic SCSI/certificate regression bundles. Python standard library only.

Usage: python tools/build_scsi_cert_cases.py OUT_DIR [--openssl PATH]
2 GB is a ceiling, not a padding target. Both payload and archive are capped.
The published fixture signing key is deliberately public test material; never use it
for a real identity. It makes RSA signatures and the resulting archives reproducible.
"""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
from datetime import datetime, timedelta, timezone

MAX_BUNDLE_BYTES = 2_000_000_000
UTC = timezone.utc
INCIDENT = datetime(2026, 12, 1, 14, 5, tzinfo=UTC)
NAA = 'naa.600a0b80001234560000000000000001'
VMLOG = 'vmfs/volumes/DS-PROD-02/vm01/vmware.log'
KERNEL = 'var/run/log/vmkernel.log'
VPXD = 'var/log/vmware/vpxd/vpxd.log'
VECS = 'commands/vecs-cli_entry_list_text.txt'
KEY = Path(__file__).parent / 'fixtures' / 'scsi-cert-test-key.pem'


def case(cid, slug, ticket, expect, decoded='', fault_files=(), incident=INCIDENT):
    return dict(id=cid, slug=slug, ticket=ticket, expect=list(expect), decoded=decoded,
                fault_files=list(fault_files), incident=incident.isoformat().replace('+00:00', 'Z'),
                epoch=int(incident.timestamp()))


CASES = [
    case('E1', 'medium-error', 'VMs on datastore DS-PROD-02 hang during writes since 14:05',
         ['esx.scsi_sense'], 'WRITE(10); CHECK CONDITION; MEDIUM ERROR / Unrecovered read error.', [KERNEL]),
    case('E2', 'hba-timeouts', 'storage very slow, VMs freezing', ['esx.scsi_sense'],
         'READ(10) / WRITE(16); HBA TIMEOUT / ABORT; no valid sense data supplied.', [KERNEL]),
    case('E3', 'thin-lun-full', 'several VMs paused', ['esx.scsi_sense'],
         'WRITE(10); DATA PROTECT / Space allocation failed write protect (thin LUN out of space).', [KERNEL, VMLOG]),
    case('E4', 'psod-with-ata-noise', 'host rebooted unexpectedly at 03:12', ['esx.psod'],
         'ATA PASS-THROUGH(16); ILLEGAL REQUEST / Invalid command operation code. Usually harmless.',
         [KERNEL, 'var/run/log/vmkwarning.log'], INCIDENT.replace(hour=3, minute=12)),
    case('E5', 'vendor-code', 'array alerts, datastore errors', ['esx.scsi_sense'],
         'WRITE(10); VENDOR SPECIFIC / Vendor or uncommon code (ASC 0xee ASCQ 0x9): check the array vendor docs.', [KERNEL]),
    case('V1', 'machine-ssl-expired', 'vSphere Client shows 503 since this morning',
         ['cert.expired', 'vc.cert_expired_svc'], fault_files=['etc/ssl/machine.crt', VECS, VPXD, 'var/log/vmware/envoy/envoy.log']),
    case('V2', 'sts-expiring', 'routine health check before change freeze', ['cert.expiring'],
         fault_files=['etc/ssl/sts.pem', VECS]),
    case('V3', 'pnid-san-mismatch', 'hosts disconnect after vCenter certificate replacement', ['cert.pnid_missing'],
         fault_files=['etc/hostname', 'etc/ssl/machine.crt', VECS, VPXD]),
    case('H1', 'healthy-vcenter', 'general check', [], fault_files=[]),
]


def dt(c):
    return datetime.fromtimestamp(c['epoch'], UTC)


def stamp(t):
    return t.strftime('%Y-%m-%dT%H:%M:%S.000Z')


def dated(t, message):
    return stamp(t) + ' ' + message


def chatter(t, process, count=120):
    return [dated(t + timedelta(seconds=(i - count // 2) * 60),
                  'info %s[2100] [Originator@6876 sub=Inventory] Refresh completed sequence=%d' % (process, i))
            for i in range(count)]


def lines(values):
    return '\n'.join(sorted(values)) + '\n'


def scsi_line(t, n, op='0x2a', h='0x0', d='0x2', sense='0x3 0x11 0x0'):
    msg = ('cpu6:2097181)WARNING: ScsiDeviceIO: 4325: Cmd(0x%x) %s, CmdSN 0x%x '
           'from world 2100 to dev "%s" failed H:%s D:%s P:0x0' % (0x45d800 + n, op, n + 1, NAA, h, d))
    if sense:
        msg += ' Valid sense data: ' + sense + '.'
    return dated(t, msg)


def base_files(c, vcenter=False):
    t = dt(c)
    host = 'vc01.corp.example.test' if vcenter else 'esx01.example.test'
    files = {
        'etc/hostname': host + '\n',
        'etc/hosts': '192.0.2.10 esx01.example.test\n198.51.100.10 vc01.corp.example.test\n',
        'etc/resolv.conf': 'nameserver 192.0.2.53\nsearch example.test\n',
        'commands/hostname.txt': host + '\n',
        'commands/date_utc.txt': stamp(t + timedelta(minutes=10)) + '\n',
        'commands/df_-h.txt': 'Filesystem Size Used Avail Use% Mounted on\n/dev/synthetic-log 20G 4G 16G 20% /var/log\n',
        'README-SYNTHETIC.txt': 'Entirely invented regression fixture. No customer data.\nSee CASE.json for ticket, UTC incident and expected findings.\n',
        'CASE.json': json.dumps(c, indent=2, sort_keys=True) + '\n',
    }
    if vcenter:
        for path, proc in [(VPXD, 'vpxd'), ('var/log/vmware/envoy/envoy.log', 'envoy'),
                           ('var/log/vmware/sso/vmware-sts-idmd.log', 'vmware-sts'),
                           ('var/log/vmware/vmon/vmon.log', 'vmon'),
                           ('var/log/vmware/vpxd-svcs/vpxd-svcs.log', 'vpxd-svcs')]:
            files[path] = lines(chatter(t, proc))
        files['var/log/vmware/vpxd/vpxd-1.log'] = lines([
            dated(t - timedelta(days=4), 'warning vpxd[2100] Task synthetic-refresh failed; retry scheduled'),
            dated(t - timedelta(days=4, seconds=-30), 'info vpxd[2100] Task synthetic-refresh retry completed')])
        files['commands/service-control_status.txt'] = 'Running: vmware-vpxd vmware-stsd vmware-vpxd-svcs\n'
    else:
        for name in ('vmkernel', 'vmkwarning', 'hostd', 'vobd', 'vpxa', 'syslog'):
            files['var/run/log/' + name + '.log'] = lines(chatter(t, name))
        files[VMLOG] = lines(chatter(t, 'vmx'))
        files['var/run/log/hostd.log.1'] = lines([
            dated(t - timedelta(days=4), 'warning hostd[2100] NTP server 192.0.2.123 unreachable'),
            dated(t - timedelta(days=4, seconds=-60), 'info hostd[2100] Time source reachable; synchronization normal')])
        files['commands/esxcli_storage_core_device_list.txt'] = (
            NAA + '\n   Display Name: Synthetic Fibre Channel Disk\n   Vendor: SYNTHETIC\n'
            '   Model: TEST-LUN\n   Is Thin Provisioned: true\n   Status: on\n')
        files['commands/esxcli_storage_core_path_list.txt'] = (
            'vmhba2:C0:T0:L1\n   Device: ' + NAA + '\n   State: active\n')
        files['commands/esxcli_storage_filesystem_list.txt'] = (
            'Mount Point Volume Name Mounted Type Size Free\n/vmfs/volumes/DS-PROD-02 DS-PROD-02 true VMFS-6 1000000000 400000000\n')
    return files


def esxi_files(c):
    files, t = base_files(c), dt(c)
    faults = []
    if c['id'] == 'E4':
        # 673 optional-command failures, exactly every 15 minutes across 7 days.
        faults = [scsi_line(t - timedelta(days=7) + timedelta(minutes=15 * n), n,
                            op='0x85', sense='0x5 0x20 0x0') for n in range(673)]
        panic = dated(t, 'cpu3:2097210)ALERT: @BlueScreen: #PF Exception 14 in world 2097210:synthetic-worker')
        faults.append(panic)
        files['var/run/log/vmkwarning.log'] += panic + '\n'
        files['var/run/log/hostd.log'] += dated(t + timedelta(minutes=4), 'info hostd[2100] Host startup complete after reboot') + '\n'
    else:
        for n in range(60):
            event = t + timedelta(seconds=n * 9)
            if c['id'] == 'E2':
                faults.append(scsi_line(event, n, op='0x28' if n % 2 == 0 else '0x8a',
                                        h='0x3' if n % 2 == 0 else '0x5', d='0x0', sense=None))
            else:
                sense = {'E1': '0x3 0x11 0x0', 'E3': '0x7 0x27 0x7', 'E5': '0x9 0xee 0x9'}[c['id']]
                faults.append(scsi_line(event, n, sense=sense))
        if c['id'] == 'E2':
            for n in range(6):
                faults.append(dated(t + timedelta(seconds=n * 75 + 5),
                    'cpu2:2097180)WARNING: ScsiDeviceIO: 1513: Device %s performance has deteriorated. I/O latency increased from average value of 200 microseconds to 24000' % NAA))
        if c['id'] == 'E3':
            for n in range(3):
                files[VMLOG] += dated(t + timedelta(seconds=15 + n * 10),
                    'warning vmx[2100] DISKLIB: There is no more space for virtual disk vm01.vmdk on datastore DS-PROD-02; VM paused pending allocation') + '\n'
    files[KERNEL] = lines(files[KERNEL].splitlines() + faults)
    return files


def openssl_run(exe, args, cwd):
    result = subprocess.run([exe] + args, cwd=cwd, capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise RuntimeError('openssl %s failed: %s' % (args[0], result.stderr.strip()))
    return result.stdout


def make_cert(exe, cn, san, start, end, serial):
    """Fixed key, serial, names and validity; RSA PKCS#1 signature is deterministic.

    ca supports explicit dates on older OpenSSL versions too. The temporary
    bootstrap cert's current dates are never used in or shipped with the bundle.
    """
    with tempfile.TemporaryDirectory(prefix='synthetic_cert_') as work:
        p = Path(work)
        shutil.copyfile(KEY, p / 'key.pem')
        (p / 'index.txt').write_text('', encoding='ascii')
        (p / 'serial.txt').write_text('%X\n' % serial, encoding='ascii')
        (p / 'newcerts').mkdir()
        config = '''[ca]
default_ca = fixture
[fixture]
database = index.txt
serial = serial.txt
new_certs_dir = newcerts
certificate = bootstrap.pem
private_key = key.pem
default_md = sha256
default_days = 400
policy = names
x509_extensions = extensions
unique_subject = no
[names]
commonName = supplied
[extensions]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature,keyEncipherment
subjectAltName = DNS:SAN_PLACEHOLDER
'''.replace('SAN_PLACEHOLDER', san)
        (p / 'ca.cnf').write_text(config, encoding='ascii')
        openssl_run(exe, ['req', '-new', '-key', 'key.pem', '-subj', '/CN=' + cn, '-out', 'request.pem'], work)
        openssl_run(exe, ['req', '-new', '-x509', '-key', 'key.pem', '-subj', '/CN=' + cn,
                          '-days', '1', '-out', 'bootstrap.pem'], work)
        openssl_run(exe, ['ca', '-selfsign', '-batch', '-notext', '-config', 'ca.cnf', '-in', 'request.pem',
                          '-out', 'cert.pem', '-startdate', start.strftime('%Y%m%d%H%M%SZ'),
                          '-enddate', end.strftime('%Y%m%d%H%M%SZ')], work)
        return (p / 'cert.pem').read_text(encoding='ascii')


def vcenter_files(c, exe):
    files, t = base_files(c, True), dt(c)
    machine = 'vc01.corp.example.test'
    sans = 'vc01.lab.example.test' if c['id'] == 'V3' else machine
    specs = [('machine.crt', machine, sans, -2 if c['id'] == 'V1' else 400),
             ('sts.pem', 'sts-signing.example.test', 'sts-signing.example.test', 20 if c['id'] == 'V2' else 400)]
    dumps = []
    for n, (name, cn, san, days) in enumerate(specs):
        expiry = t + timedelta(days=days)
        files['etc/ssl/' + name] = make_cert(exe, cn, san, t - timedelta(days=365), expiry,
                                            1000 + ord(c['id'][0]) * 100 + int(c['id'][1]) * 10 + n)
        # Deliberately follows the supplied VECS-style Subject / Not After layout.
        dumps.append('Alias : %s\n    Subject: CN = %s\n    Validity\n'
                     '        Not Before: %s GMT\n        Not After : %s GMT\n'
                     '        X509v3 Subject Alternative Name:\n            DNS:%s\n' %
                     (name, cn, (t - timedelta(days=365)).strftime('%b %d %H:%M:%S %Y'),
                      expiry.strftime('%b %d %H:%M:%S %Y'), san))
    files[VECS] = '\n'.join(dumps)
    if c['id'] == 'V1':
        files[VPXD] += dated(t, 'error vpxd[2100] [Originator@6876 sub=SSL] Machine SSL certificate has expired; refusing service initialization') + '\n'
        files['var/log/vmware/vmon/vmon.log'] += dated(t + timedelta(seconds=5), 'error vmon[2100] Service vmware-vpxd failed to start') + '\n'
        files['var/log/vmware/envoy/envoy.log'] += dated(t + timedelta(seconds=10), 'error envoy[2100] HTTP 503 Service Unavailable: no healthy upstream') + '\n'
        files['commands/service-control_status.txt'] = 'Stopped: vmware-vpxd\nRunning: vmware-stsd\n'
    elif c['id'] == 'V3':
        files[VPXD] += dated(t, 'warning vpxd[2100] [Originator@6876 sub=SSL] SSL certificate verify failed: PNID vc01.corp.example.test absent from SAN vc01.lab.example.test') + '\n'
        files[VPXD] += dated(t + timedelta(seconds=5), 'warning vpxd[2100] Host esx01.example.test disconnected following endpoint name verification') + '\n'
    return files


def write_bundle(c, files, out_dir, max_bytes=MAX_BUNDLE_BYTES):
    if not 0 < max_bytes <= MAX_BUNDLE_BYTES:
        raise ValueError('Limit must be between 1 and 2,000,000,000 bytes')
    if not 10 <= len(files) <= 30:
        raise ValueError('Expected 10-30 files per bundle')
    encoded = {name: content.encode('utf-8') for name, content in files.items()}
    payload = sum(map(len, encoded.values()))
    if payload > max_bytes:
        raise ValueError(c['id'] + ': extracted payload exceeds size limit')
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    target = out / (c['id'] + '-' + c['slug'] + '.tgz')
    fd, temp_path = tempfile.mkstemp(prefix=target.stem + '-', suffix='.tmp', dir=out)
    try:
        with os.fdopen(fd, 'wb') as raw:
            with gzip.GzipFile(fileobj=raw, mode='wb', filename='', mtime=0) as gz:
                with tarfile.open(fileobj=gz, mode='w|', format=tarfile.USTAR_FORMAT) as tar:
                    for name, content in sorted(encoded.items()):
                        member = tarfile.TarInfo(name)
                        member.size = len(content)
                        member.mtime = c['epoch']
                        member.mode = 0o644
                        member.uid = member.gid = 0
                        tar.addfile(member, io.BytesIO(content))
        size = os.path.getsize(temp_path)
        if size > max_bytes:
            raise ValueError(c['id'] + ': compressed archive exceeds size limit')
        os.replace(temp_path, target)
    finally:
        if os.path.exists(temp_path):
            os.unlink(temp_path)
    return dict(id=c['id'], file=target.name, bytes=size, extracted_bytes=payload, files=len(files),
                sha256=hashlib.sha256(target.read_bytes()).hexdigest())


def build_all(out_dir, openssl=None):
    exe = openssl if openssl is not None else shutil.which('openssl')
    if exe:
        exe = str(Path(exe).resolve())
        openssl_run(exe, ['version'], None)  # Installed but broken is an error, not a skip.
    results, skipped = [], []
    for c in CASES:
        if c['id'][0] != 'E' and not exe:
            skipped.append(dict(id=c['id'], reason='openssl not installed; certificate case skipped'))
            continue
        files = esxi_files(c) if c['id'].startswith('E') else vcenter_files(c, exe)
        results.append(write_bundle(c, files, out_dir))
    manifest = dict(synthetic=True, max_bundle_bytes=MAX_BUNDLE_BYTES,
                    size_limit_scope='compressed archive and extracted file payload, per bundle',
                    bundles=results, skipped=skipped)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'manifest.json').write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    return manifest


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('out_dir')
    parser.add_argument('--openssl', help='Path to openssl (otherwise find on PATH)')
    args = parser.parse_args()
    result = build_all(args.out_dir, args.openssl)
    for row in result['bundles']:
        print('%s: %s (%d bytes; %d extracted; %d files)' %
              (row['id'], row['file'], row['bytes'], row['extracted_bytes'], row['files']))
    for row in result['skipped']:
        print('SKIP %s: %s' % (row['id'], row['reason']))
