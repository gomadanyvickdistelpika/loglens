"""Decode ESXi SCSI failure lines (ScsiDeviceIO / NMP) into plain English.

Sources: the public T10 SCSI tables (sense keys, ASC/ASCQ, operation codes) and VMware's
publicly documented H:/D:/P: status values. Triage aid only: always confirm against the
array vendor's own documentation, because vendors may add their own ASC/ASCQ meanings.

Example line:
  ScsiDeviceIO: 4325: Cmd(0x45d8) 0x2a, CmdSN 0x1 from world 0 to dev "naa.600..." failed
  H:0x0 D:0x2 P:0x0 Valid sense data: 0x3 0x11 0x0.
"""
import re

HOST = {
    0x0: ('OK', 'No error from the HBA/driver.'),
    0x1: ('NO_CONNECT', 'The HBA could not reach the target (path or device gone). Check fabric, zoning and path state.'),
    0x2: ('BUS_BUSY', 'The bus/link was busy. Usually transient; check if it repeats.'),
    0x3: ('TIMEOUT', 'The command timed out at the HBA. Look for latency, congestion or a slow array.'),
    0x4: ('BAD_TARGET', 'The target did not respond or was not found.'),
    0x5: ('ABORT', 'The command was aborted, usually after a timeout. Check array latency and HBA firmware/driver.'),
    0x6: ('PARITY', 'Parity error on the bus.'),
    0x7: ('ERROR', 'Generic HBA/driver error. Check the HBA driver and firmware versions.'),
    0x8: ('RESET', 'The command was cancelled by a bus/target/LUN reset.'),
    0x9: ('BAD_INTR', 'Unexpected interrupt from the HBA.'),
    0xa: ('PASSTHROUGH', 'Passed through to the device without retry.'),
    0xb: ('SOFT_ERROR', 'Soft error; the command can be retried.'),
    0xc: ('IMM_RETRY', 'Retry immediately requested by the driver.'),
    0xd: ('REQUEUE', 'Requeue requested by the driver.'),
    0xe: ('TRANSPORT_DISRUPTED', 'The transport (link) was disrupted. Check cabling, switch ports and link resets.'),
    0xf: ('TRANSPORT_FAILFAST', 'The transport failed fast (link down). Check the physical path.'),
}

DEVICE = {
    0x00: ('GOOD', 'The device completed the command.'),
    0x02: ('CHECK CONDITION', 'The device returned an error; the sense data below says why.'),
    0x04: ('CONDITION MET', 'Condition met.'),
    0x08: ('BUSY', 'The device is busy. Look at array load and queue depth.'),
    0x18: ('RESERVATION CONFLICT', 'Another host holds a SCSI reservation on this LUN (often MSCS/WSFC RDMs or a stuck reservation).'),
    0x22: ('COMMAND TERMINATED', 'Command terminated by the device.'),
    0x28: ('TASK SET FULL / QUEUE FULL', 'The array queue is full. Review queue depth and array load.'),
    0x30: ('ACA ACTIVE', 'Auto contingent allegiance active.'),
    0x40: ('TASK ABORTED', 'The device aborted the command.'),
}

PLUGIN = {
    0x0: ('GOOD', 'No error from the multipathing plugin.'),
    0x1: ('TRANSIENT', 'Transient error reported by the plugin.'),
    0x2: ('SNAPSHOT', 'The LUN looks like a snapshot/replica.'),
    0x3: ('RESERVATION_LOST', 'A SCSI reservation was lost.'),
    0x4: ('REQUEUE', 'The plugin asked for the command to be requeued.'),
    0x5: ('ATS_MISCOMPARE', 'An ATS (compare-and-write) lock check failed.'),
    0x6: ('THINPROV_BUSY_GROWING', 'The thin LUN is growing.'),
    0x7: ('THINPROV_ATQUOTA', 'The thin LUN is at its quota.'),
    0x8: ('THINPROV_NOSPACE', 'The thin-provisioned LUN is out of space on the array.'),
}

SENSE_KEY = {
    0x0: ('NO SENSE', 'No specific sense key.'),
    0x1: ('RECOVERED ERROR', 'The device recovered the error itself.'),
    0x2: ('NOT READY', 'The LUN is not ready (starting, in transition, or offline).'),
    0x3: ('MEDIUM ERROR', 'Unrecoverable media error on the array disk.'),
    0x4: ('HARDWARE ERROR', 'Hardware failure in the array/target.'),
    0x5: ('ILLEGAL REQUEST', 'The device does not support this command or field (often harmless).'),
    0x6: ('UNIT ATTENTION', 'The device state changed (reset, LUN or capacity change).'),
    0x7: ('DATA PROTECT', 'The LUN is write-protected or out of thin space.'),
    0x8: ('BLANK CHECK', 'Blank check.'),
    0x9: ('VENDOR SPECIFIC', 'Vendor-specific: ask the array vendor.'),
    0xa: ('COPY ABORTED', 'A copy (XCOPY) operation was aborted.'),
    0xb: ('ABORTED COMMAND', 'The target aborted the command; it can usually be retried.'),
    0xd: ('VOLUME OVERFLOW', 'Volume overflow.'),
    0xe: ('MISCOMPARE', 'The compare failed (for example an ATS heartbeat miscompare).'),
}

ASC = {
    (0x00, 0x00): 'No additional sense information',
    (0x04, 0x00): 'LUN not ready, cause not reportable',
    (0x04, 0x01): 'LUN in the process of becoming ready',
    (0x04, 0x02): 'LUN not ready, initializing command required',
    (0x04, 0x03): 'LUN not ready, manual intervention required',
    (0x04, 0x0a): 'LUN not accessible, asymmetric access state transition (ALUA)',
    (0x04, 0x0b): 'LUN not accessible, target port in standby state',
    (0x04, 0x0c): 'LUN not accessible, target port in unavailable state',
    (0x08, 0x01): 'LUN communication time-out',
    (0x0c, 0x00): 'Write error',
    (0x11, 0x00): 'Unrecovered read error',
    (0x1d, 0x00): 'Miscompare during verify operation',
    (0x20, 0x00): 'Invalid command operation code',
    (0x24, 0x00): 'Invalid field in CDB',
    (0x25, 0x00): 'Logical unit not supported',
    (0x26, 0x00): 'Invalid field in parameter list',
    (0x27, 0x00): 'Write protected',
    (0x27, 0x07): 'Space allocation failed write protect (thin LUN out of space)',
    (0x28, 0x00): 'Not ready to ready change, medium may have changed',
    (0x29, 0x00): 'Power on, reset or bus device reset occurred',
    (0x29, 0x02): 'SCSI bus reset occurred',
    (0x29, 0x03): 'Bus device reset function occurred',
    (0x2a, 0x01): 'Mode parameters changed',
    (0x2a, 0x06): 'Asymmetric access state changed (ALUA)',
    (0x2a, 0x09): 'Capacity data has changed',
    (0x38, 0x07): 'Thin provisioning soft threshold reached',
    (0x3a, 0x00): 'Medium not present',
    (0x3e, 0x01): 'Logical unit failure',
    (0x3f, 0x0e): 'Reported LUNs data has changed',
    (0x44, 0x00): 'Internal target failure',
    (0x47, 0x00): 'SCSI parity error',
    (0x4b, 0x00): 'Data phase error',
    (0x55, 0x03): 'Insufficient resources',
}

OPCODE = {
    0x00: 'TEST UNIT READY', 0x12: 'INQUIRY', 0x1a: 'MODE SENSE(6)', 0x25: 'READ CAPACITY(10)',
    0x28: 'READ(10)', 0x2a: 'WRITE(10)', 0x35: 'SYNCHRONIZE CACHE(10)', 0x42: 'UNMAP',
    0x4d: 'LOG SENSE', 0x5e: 'PERSISTENT RESERVE IN', 0x5f: 'PERSISTENT RESERVE OUT',
    0x83: 'EXTENDED COPY (XCOPY)', 0x84: 'RECEIVE COPY RESULTS', 0x85: 'ATA PASS-THROUGH(16)',
    0x88: 'READ(16)', 0x89: 'COMPARE AND WRITE (ATS)', 0x8a: 'WRITE(16)', 0x93: 'WRITE SAME(16)',
    0x9e: 'READ CAPACITY(16) / SERVICE ACTION IN', 0xa0: 'REPORT LUNS', 0xa3: 'MAINTENANCE IN (REPORT TARGET PORT GROUPS)',
}

_STATUS = re.compile(r'H:(0x[0-9a-f]+)\s+D:(0x[0-9a-f]+)\s+P:(0x[0-9a-f]+)', re.I)
_SENSE = re.compile(r'(Valid|Possible) sense data:\s*(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)', re.I)
_OP = re.compile(r'Cmd\((?:0x)?[0-9a-f]+\)\s+(0x[0-9a-f]+)|\bcmd (0x[0-9a-f]+)\b', re.I)
_DEV = re.compile(r'(?:dev|device)\s+"?((?:naa|eui|t10|mpx)\.[\w:.-]+)', re.I)

# Commands that many arrays legitimately do not support: ILLEGAL REQUEST on these is usually noise.
_BENIGN_OPS = {0x1a, 0x4d, 0x85, 0x9e, 0xa3, 0x12}


def _h(v):
    return int(v, 16)


def decode(line):
    """Return a dict describing one SCSI failure line, or None if the line has no H:/D:/P: status."""
    m = _STATUS.search(line)
    if not m:
        return None
    h, d, p = (_h(x) for x in m.groups())
    out = dict(raw=m.group(0), host=dict(code='0x%x' % h, name=HOST.get(h, ('UNKNOWN', ''))[0], meaning=HOST.get(h, ('', 'Unknown host status.'))[1]),
               device=dict(code='0x%x' % d, name=DEVICE.get(d, ('UNKNOWN', ''))[0], meaning=DEVICE.get(d, ('', 'Unknown device status.'))[1]),
               plugin=dict(code='0x%x' % p, name=PLUGIN.get(p, ('UNKNOWN', ''))[0], meaning=PLUGIN.get(p, ('', 'Unknown plugin status.'))[1]),
               command=None, device_id=None, sense=None, benign=False)
    om = _OP.search(line)
    op = None
    if om:
        op = _h(om.group(1) or om.group(2))
        out['command'] = dict(code='0x%x' % op, name=OPCODE.get(op, 'opcode 0x%x' % op))
    dm = _DEV.search(line)
    if dm:
        out['device_id'] = dm.group(1)
    sm = _SENSE.search(line)
    if sm:
        k, a, q = (_h(x) for x in sm.groups()[1:])
        name, meaning = SENSE_KEY.get(k, ('UNKNOWN', 'Unknown sense key.'))
        asc = ASC.get((a, q)) or (ASC.get((a, 0)) + ' (qualifier 0x%x)' % q if (a, 0) in ASC else 'Vendor or uncommon code (ASC 0x%x ASCQ 0x%x): check the array vendor docs' % (a, q))
        out['sense'] = dict(valid=sm.group(1).lower() == 'valid', key='0x%x' % k, key_name=name, key_meaning=meaning,
                            asc='0x%x' % a, ascq='0x%x' % q, asc_meaning=asc)
        if k == 0x5 and op in _BENIGN_OPS and h == 0 and p == 0:
            out['benign'] = True
    out['summary'] = summary(out)
    return out


def summary(x):
    """One plain-English sentence for a decoded line."""
    parts = []
    if x['command']:
        parts.append('%s command' % x['command']['name'])
    else:
        parts.append('SCSI command')
    if x['device_id']:
        parts.append('to %s' % x['device_id'])
    s = ' '.join(parts) + ' failed: '
    bits = []
    if x['host']['code'] != '0x0':
        bits.append('HBA says %s (%s)' % (x['host']['name'], x['host']['meaning'].rstrip('.')))
    if x['device']['code'] != '0x0':
        bits.append('device says %s' % x['device']['name'])
    if x['plugin']['code'] != '0x0':
        bits.append('multipathing says %s' % x['plugin']['name'])
    if x['sense'] and x['sense']['key'] != '0x0':
        bits.append('%s / %s' % (x['sense']['key_name'], x['sense']['asc_meaning']))
    s += '; '.join(bits) if bits else 'no error codes set'
    if x['benign']:
        s += '. Usually harmless: the array does not support this optional command.'
    return s + ('' if s.endswith('.') else '.')


def decode_many(lines, limit=5):
    """Decode distinct status combinations from a list of lines (most useful first)."""
    seen, out = set(), []
    for ln in lines:
        x = decode(ln)
        if not x:
            continue
        key = (x['raw'], x['sense'] and (x['sense']['key'], x['sense']['asc'], x['sense']['ascq']), x['command'] and x['command']['code'])
        if key in seen:
            continue
        seen.add(key)
        out.append(x)
    out.sort(key=lambda x: x['benign'])
    return out[:limit]
