#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check that a file is a kernel collection (MH_FILESET) xnu.ko can load, and that it carries what we expect.

    verify-kc.py KC.macho [--need com.apple.kernel:_mockfs_vfsops ...] [--expect-kext com.apple.kec.corecrypto ...]
                           [--json OUT.json] [--quiet]

xnu.ko's loader (noGPL/src/macho.c:79) takes an MH_FILESET: the collection's own segments plus one
LC_FILESET_ENTRY per kext, the kernel among them as `com.apple.kernel`. A kernel linked on its own (a plain
MH_EXECUTE Mach-O) has none of that, and this is what tells the two apart in a build log.

Checks, in order, each one a hard failure:
  1. MH_MAGIC_64 and filetype MH_FILESET.
  2. the collection's segments, LC_DYLD_CHAINED_FIXUPS, and a __PRELINK_INFO plist with the kernel's kpi pseudo-extensions.
  3. every LC_FILESET_ENTRY's own Mach-O header parses inside the file.
  4. --need SYMBOLS: `entry:symbol` or `symbol`, looked up in that entry's LC_SYMTAB (kernel entry by default).

Exit status 1 with the reason on stdout for a collection that does not pass; 0 for one that does.
"""
import json
import plistlib
import struct
import sys
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
MH_FILESET = 0xC  # macho.py: MH_KEXT_BUNDLE is 0xB, MH_FILESET 0xC
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_UNIXTHREAD = 0x5
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_FILESET_ENTRY = 0x80000035
KERNEL_ID = 'com.apple.kernel'


def cstr(raw, off, limit=4096):
    end = raw.find(b'\0', off, off + limit)
    return raw[off:end if end >= 0 else off + limit].decode('utf-8', 'replace')


def load_commands(raw, off, ncmds, sizeofcmds):
    """(cmd, offset of the command, body offset) for each load command starting at `off`."""
    out, p, end = [], off, off + sizeofcmds
    for _ in range(ncmds):
        if p + 8 > end:
            raise ValueError(f'load command {len(out)} runs past LC data at 0x{p:x}')
        cmd, size = struct.unpack_from('<II', raw, p)
        if size < 8 or p + size > end:
            raise ValueError(f'load command {len(out)} (cmd 0x{cmd:x}) has a bad size {size}')
        out.append((cmd, p))
        p += size
    return out


def parse_macho(raw, base, what):
    """The bits of one Mach-O we check: segments, symtab, fileset entries, chained fixups."""
    if base + 32 > len(raw):
        raise ValueError(f'{what}: header at 0x{base:x} runs past the end of the file')
    magic, cputype, cpusub, filetype, ncmds, sizeofcmds = struct.unpack_from('<IiiIII', raw, base)
    if magic != MH_MAGIC_64:
        raise ValueError(f'{what}: not a 64-bit Mach-O (magic 0x{magic:08x} at 0x{base:x})')
    segs, fileset, symtab, fixups = {}, [], None, None
    for cmd, p in load_commands(raw, base + 32, ncmds, sizeofcmds):
        if cmd == LC_SEGMENT_64:
            name = cstr(raw, p + 8, 16)
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<QQQQ', raw, p + 24)
            segs[name] = {'vmaddr': vmaddr, 'vmsize': vmsize, 'fileoff': fileoff, 'filesize': filesize}
        elif cmd == LC_FILESET_ENTRY:
            vmaddr, fileoff, name_off = struct.unpack_from('<QQI', raw, p + 8)
            # entry_id is an lc_str: an offset from the start of this load command (macho.py:100 reads it the same way)
            fileset.append({'entry_id': cstr(raw, p + name_off), 'fileoff': fileoff, 'vmaddr': vmaddr})
        elif cmd == LC_SYMTAB:
            symtab = struct.unpack_from('<IIII', raw, p + 8)
        elif cmd == LC_DYLD_CHAINED_FIXUPS:
            fixups = struct.unpack_from('<II', raw, p + 8)
    return {'cputype': cputype, 'cpusubtype': cpusub, 'filetype': filetype, 'segments': segs,
            'fileset': fileset, 'symtab': symtab, 'chained_fixups': fixups, 'what': what}


def symbols(raw, m):
    """Names in a Mach-O's LC_SYMTAB, as {name: address}."""
    if not m['symtab']:
        return {}
    symoff, nsyms, stroff, strsize = m['symtab']
    out = {}
    for i in range(nsyms):
        p = symoff + i * 16
        if p + 16 > len(raw):
            break
        strx, ntype, _sect, _desc, value = struct.unpack_from('<IBBHQ', raw, p)
        if (ntype & 0xE0) or not (ntype & 0x01):
            continue
        out[cstr(raw, stroff + strx, strsize)] = value
    return out


def prelink_info(raw, m):
    seg = m['segments'].get('__PRELINK_INFO')
    if not seg or not seg['filesize']:
        return []
    blob = raw[seg['fileoff']:seg['fileoff'] + seg['filesize']].split(b'\0', 1)[0]
    try:
        plist = plistlib.loads(blob)
    except Exception as e:  # noqa: BLE001 - any parse failure is the finding
        return [{'error': f'__PRELINK_INFO does not parse: {e}'}]
    return plist.get('_PrelinkInfoDictionary', [])


def main(argv):
    args, opts = [], {'need': [], 'expect': [], 'json': None, 'quiet': False}
    i = 1
    while i < len(argv):
        a = argv[i]
        if a in ('--need', '--expect-kext', '--json'):
            v = argv[i + 1] if i + 1 < len(argv) else ''
            i += 2
            if a == '--need':
                opts['need'].append(v)
            elif a == '--expect-kext':
                opts['expect'].append(v)
            else:
                opts['json'] = v
            continue
        if a == '--quiet':
            opts['quiet'] = True
            i += 1
            continue
        args.append(a)
        i += 1
    if not args:
        print(__doc__, file=sys.stderr)
        return 2
    path = Path(args[0])
    raw = path.read_bytes()
    problems, out = [], {'file': str(path), 'size': len(raw)}

    try:
        kc = parse_macho(raw, 0, 'collection')
    except ValueError as e:
        print(f'FAIL {path}: {e}', file=sys.stdout)
        return 1
    if kc['filetype'] != MH_FILESET:
        print(f'FAIL {path}: filetype 0x{kc["filetype"]:x} is not MH_FILESET (0x{MH_FILESET:x}): '
              'this is a kernel on its own, not a kernel collection', file=sys.stdout)
        return 1
    if not kc['chained_fixups']:
        problems.append('no LC_DYLD_CHAINED_FIXUPS: the collection has no fixups to rebase')
    for want in ('__PRELINK_TEXT', '__DATA_CONST', '__TEXT_EXEC', '__PRELINK_INFO', '__DATA', '__LINKEDIT'):
        if want not in kc['segments']:
            problems.append(f'no {want} segment')
    prelink = prelink_info(raw, kc)
    kpi = [e.get('CFBundleIdentifier', '?') for e in prelink if e.get('OSKernelResource')]
    if not kpi:
        problems.append('__PRELINK_INFO lists no kernel pseudo-extension (com.apple.kpi.*)')
    ids = [e['entry_id'] for e in kc['fileset']]
    if KERNEL_ID not in ids:
        problems.append(f'no LC_FILESET_ENTRY for {KERNEL_ID} (entries: {ids})')
    for want in opts['expect']:
        if want not in ids:
            problems.append(f'no LC_FILESET_ENTRY for {want} (entries: {ids})')

    entries = {}
    for e in kc['fileset']:
        try:
            m = parse_macho(raw, e['fileoff'], e['entry_id'])
        except ValueError as err:
            problems.append(str(err))
            continue
        m['symbols'] = symbols(raw, m)
        entries[e['entry_id']] = m
    for need in opts['need']:
        entry, _, sym = need.rpartition(':')
        m = entries.get(entry or KERNEL_ID)
        if not m:
            problems.append(f'--need {need}: entry {entry or KERNEL_ID} is not in the collection')
        elif sym not in m['symbols']:
            problems.append(f'--need {need}: {sym} is not in {entry or KERNEL_ID}\'s symbol table')

    out.update({
        'filetype': hex(kc['filetype']),
        'cpu': f'0x{kc["cputype"] & 0xffffffff:08x}/0x{kc["cpusubtype"] & 0xffffffff:08x}',
        'segments': {n: hex(s['vmsize']) for n, s in kc['segments'].items()},
        'chained_fixups': bool(kc['chained_fixups']),
        'prelink_kpi': kpi,
        'entries': {i: {'segments': sorted(m['segments']), 'symbols': len(m['symbols'])}
                    for i, m in entries.items()},
        'problems': problems,
    })
    if opts['json']:
        Path(opts['json']).write_text(json.dumps(out, indent=1) + '\n', encoding='utf-8')
    if problems:
        print(f'FAIL {path}: ' + '; '.join(problems), file=sys.stdout)
        return 1
    if not opts['quiet']:
        print(f'OK {path}: MH_FILESET, {len(kc["segments"])} segments, {len(ids)} fileset entries, '
              f'{len(kpi)} kpi pseudo-extensions, chained fixups')
        for name, m in entries.items():
            size = sum(s['vmsize'] for s in m['segments'].values())
            print(f'  {name:32s} {size:#011x} {len(m["symbols"]):6d} symbols')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
