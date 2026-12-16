"""Decode ESXi machine-check (MCE) lines from vmkernel.log into plain English.

Example:  MCE: 190: cpu1: bank3: status=0x9020000f0120100e: (VAL=1, OVFLW=0, UC=1, EN=1, PCC=1, S=0, AR=0), Addr:0x0 (invalid), Misc:0x0 (invalid)

Source: the public IA32_MCi_STATUS layout and MCA error-code tables in the Intel 64 and IA-32 Architectures
Software Developer's Manual, Vol. 3B (Machine-Check Architecture), the same decoding VMware KB 1005184 walks
through by hand. Intel processors only: AMD uses different model-specific codes. The architectural part
(flags and compound error code) is decoded; model-specific bits are not, so the hardware vendor must confirm.
Idea credit: ConvertFrom-VMHostMCELog by Han, Ho-Sung (github.com/funksoul) and vmware-psod-reader.
"""
import re

_LINE = re.compile(r'MCE:\s*\d+:\s*cpu(\d+):\s*bank(\d+):\s*status=(0x[0-9a-f]+)', re.I)
_ADDR = re.compile(r'Addr:(0x[0-9a-f]+)\s*\((valid|invalid)\)', re.I)

LEVEL = {0: 'L0', 1: 'L1 cache', 2: 'L2 cache', 3: 'generic level'}
TTYPE = {0: 'instruction', 1: 'data', 2: 'generic'}
RRRR = {0: 'generic error', 1: 'read', 2: 'write', 3: 'data read', 4: 'data write', 5: 'instruction fetch',
        6: 'prefetch', 7: 'eviction', 8: 'snoop'}
MMM = {0: 'generic', 1: 'memory read', 2: 'memory write', 3: 'address/command', 4: 'memory scrubbing'}
SIMPLE = {0x0000: 'No error', 0x0001: 'Unclassified error', 0x0002: 'Microcode ROM parity error',
          0x0003: 'External error (from another processor or the chipset)', 0x0004: 'FRC (functional redundancy check) error',
          0x0005: 'Internal parity error', 0x0006: 'SMM handler code access violation',
          0x0400: 'Internal timer error', 0x0E0B: 'I/O error'}


def _bit(v, n):
    return (v >> n) & 1


def error_code(code):
    """Name the architectural MCA error code (bits 15:0) and the hardware area it points at."""
    if code in SIMPLE:
        return SIMPLE[code], 'cpu' if code not in (0x0003, 0x0E0B) else 'platform'
    if code & 0xFC00 == 0x0400:
        return 'Internal unclassified error', 'cpu'
    c = code & ~(1 << 12)                     # drop the correction-report-filtering bit F
    if c & 0xFFFC == 0x000C:
        return 'Generic cache hierarchy error (%s)' % LEVEL[c & 3], 'cpu'
    if c & 0xFFF0 == 0x0010:
        return 'TLB error (%s, %s)' % (TTYPE.get((c >> 2) & 3, '?'), LEVEL[c & 3]), 'cpu'
    if c & 0xFF80 == 0x0080:
        ch = c & 0xF
        return 'Memory controller error (%s, channel %s)' % (MMM.get((c >> 4) & 7, 'unknown'), 'not specified' if ch == 0xF else ch), 'memory'
    if c & 0xFF00 == 0x0100:
        return 'Cache hierarchy error (%s, %s, %s)' % (RRRR.get((c >> 4) & 0xF, 'unknown'), TTYPE.get((c >> 2) & 3, '?'), LEVEL[c & 3]), 'cpu'
    if c & 0xF800 == 0x0800:
        return 'Bus / interconnect error (%s)' % RRRR.get((c >> 4) & 0xF, 'unknown'), 'platform'
    return 'Model-specific or unknown code 0x%04x: check the CPU vendor documentation' % code, 'unknown'


def decode(line):
    m = _LINE.search(line)
    if not m:
        return None
    cpu, bank, st = int(m.group(1)), int(m.group(2)), int(m.group(3), 16)
    flags = dict(VAL=_bit(st, 63), OVER=_bit(st, 62), UC=_bit(st, 61), EN=_bit(st, 60), MISCV=_bit(st, 59),
                 ADDRV=_bit(st, 58), PCC=_bit(st, 57), S=_bit(st, 56), AR=_bit(st, 55))
    code = st & 0xFFFF
    what, area = error_code(code)
    if not flags['VAL']:
        sev = 'not valid'
    elif flags['UC'] and flags['PCC']:
        sev = 'fatal (uncorrected, processor context corrupt: causes a PSOD)'
    elif flags['UC']:
        sev = 'uncorrected'
    else:
        sev = 'corrected'
    a = _ADDR.search(line)
    out = dict(raw=m.group(0), cpu=cpu, bank=bank, status='0x%016x' % st, flags=flags, code='0x%04x' % code,
               meaning=what, area=area, severity=sev, overflow=bool(flags['OVER']),
               address=a.group(1) if a and a.group(2).lower() == 'valid' else None)
    hint = {'memory': 'Points at memory: check the DIMMs and memory controller with the server vendor (iLO/iDRAC/XCC hardware log).',
            'cpu': 'Points at the CPU or its caches: check the processor with the server vendor; update BIOS/microcode.',
            'platform': 'Points at the bus, chipset or a device: check the server hardware log and firmware.',
            'unknown': 'Ask the server/CPU vendor to decode the model-specific bits.'}[area]
    out['summary'] = 'CPU %d bank %d: %s, %s%s. %s' % (cpu, bank, what, sev, ' (earlier errors were lost: overflow)' if flags['OVER'] else '', hint)
    return out


def decode_many(lines, limit=5):
    seen, out = set(), []
    for ln in lines:
        x = decode(ln)
        if not x or (x['status'], x['bank']) in seen:
            continue
        seen.add((x['status'], x['bank']))
        out.append(x)
    out.sort(key=lambda x: (0 if x['severity'].startswith('fatal') else 1 if x['severity'] == 'uncorrected' else 2))
    return out[:limit]
