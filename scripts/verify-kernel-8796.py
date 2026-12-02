#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check that a built kernel is the one iPhone X (A11/T8015) needs: arm64, xnu-8796, with the linux64 machine layer.

    verify-kernel-8796.py KERNEL.macho [--json OUT.json] [--quiet]

A11 has no arm64e and no PAC, so an arm64e kernel is the wrong build even though it boots: it carries 20k pacibsp
instructions, and the hosted machine layer's PAC workarounds (binary patches over `brk #0xc472`) do not exist in a real
A11 kernel. The iOS 16.5.1 A11 kernel is `Darwin 22.5.0`/`xnu-8796.122.5`/`RELEASE_ARM64_T8015`, arm64, 16 KB pages.

Fails (exit 1, reason on stdout) unless all of these hold:
  1. MH_MAGIC_64, MH_EXECUTE, cputype CPU_TYPE_ARM64 (0x0100000c).
  2. cpusubtype is CPU_SUBTYPE_ARM64_ALL (0x0), i.e. no ARM64E capability bit 0x80000000.
  3. no `pacibsp` (0xd503237f) instruction, or fewer than --max-pac (default 0).
  4. the version string is Dawin 22.x (xnu-8796) unless --allow-any-version.
  5. the linux64 machine layer's hooks are in the symbol table.
"""
import json
import re
import struct
import sys
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
MH_EXECUTE = 0x2
CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_ARM64E = 0x80000002
PACIBSP = bytes.fromhex('7f2303d5')
# The machine layer: the hook variable, the fault path, the slide holder, and arm_init itself
# (private-extern symbol from osfmk/arm/arm_init.c).
HOOKS = ('_linux64_hook', '_linux64_kernel_fault', '_linux64_slide', '_arm_init')
OPTIONAL_HOOKS = ()


def parse(raw):
    magic, cputype, cpusub, filetype, ncmds, sizeofcmds = struct.unpack_from('<IiiIII', raw, 0)
    symtab = None
    p, end = 32, 32 + sizeofcmds
    for _ in range(ncmds):
        if p + 8 > end:
            raise ValueError('load commands run past LC data')
        cmd, size = struct.unpack_from('<II', raw, p)
        if cmd == 0x2:
            symtab = struct.unpack_from('<IIII', raw, p + 8)
        p += size
    return {'magic': magic, 'cputype': cputype & 0xffffffff, 'cpusubtype': cpusub & 0xffffffff,
            'filetype': filetype, 'ncmds': ncmds, 'symtab': symtab}


def names(raw, symtab):
    if not symtab:
        return set()
    symoff, nsyms, stroff, strsize = symtab
    out = set()
    for i in range(nsyms):
        p = symoff + i * 16
        if p + 16 > len(raw):
            break
        strx, ntype = struct.unpack_from('<IB', raw, p)
        # N_SECT (0x0e) counts even when the symbol is private extern (N_PEXT) rather than N_EXT:
        # arm_init is emitted that way, and it is still a symbol in the kernel.
        if (ntype & 0xE0) or not (ntype & 0x0f):
            continue
        e = raw.find(b'\0', stroff + strx, stroff + strsize)
        out.add(raw[stroff + strx:e if e >= 0 else stroff + strsize].decode('utf-8', 'replace'))
    return out


def main(argv):
    args, opts = [], {'json': None, 'quiet': False, 'max_pac': 0, 'allow_any_version': False}
    i = 1
    while i < len(argv):
        a = argv[i]
        if a in ('--json', '--max-pac'):
            opts[a[2:].replace('-', '_')] = argv[i + 1]
            i += 2
            continue
        if a == '--allow-any-version':
            opts['allow_any_version'] = True
            i += 1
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
    max_pac = int(opts['max_pac'])
    problems = []
    try:
        m = parse(raw)
    except ValueError as e:
        print(f'FAIL {path}: {e}')
        return 1
    if m['magic'] != MH_MAGIC_64 or m['filetype'] != MH_EXECUTE:
        problems.append(f'not a 64-bit MH_EXECUTE (magic 0x{m["magic"]:08x}, filetype 0x{m["filetype"]:x})')
    if m['cputype'] != CPU_TYPE_ARM64:
        problems.append(f'cputype 0x{m["cputype"]:08x} is not arm64 (0x{CPU_TYPE_ARM64:08x})')
    if m['cpusubtype'] == CPU_SUBTYPE_ARM64E or m['cpusubtype'] & 0x80000000:
        problems.append(f'cpusubtype 0x{m["cpusubtype"]:08x} is arm64e: iPhone X (A11) is plain arm64, no PAC')
    pac = raw.count(PACIBSP)
    if pac > max_pac:
        problems.append(f'{pac} pacibsp instructions: A11 has no PAC (expected at most {max_pac})')
    darwin = re.search(rb'Darwin Kernel Version ([0-9]+)\.([0-9]+)\.', raw)
    xnu = re.search(rb'xnu-([0-9]+)\.', raw)
    if not darwin and not opts['allow_any_version']:
        problems.append('no "Darwin Kernel Version" string')
    elif darwin and not opts['allow_any_version'] and darwin.group(1) != b'22':
        problems.append(f'Darwin {darwin.group(1).decode()}.x is not iOS 16 (Darwin 22.x)')
    syms = names(raw, m['symtab'])
    for hook in HOOKS:
        if hook not in syms:
            problems.append(f'{hook} missing: no linux64 machine layer in this build')
    out = {'file': str(path), 'size': len(raw), 'cputype': hex(m['cputype']), 'cpusubtype': hex(m['cpusubtype']),
           'pacibsp': pac, 'darwin': darwin.group(0).decode() if darwin else None,
           'xnu': xnu.group(0).decode() if xnu else None, 'symbols': len(syms),
           'hooks': {h: (h in syms) for h in HOOKS + OPTIONAL_HOOKS}, 'problems': problems}
    if opts['json']:
        Path(opts['json']).write_text(json.dumps(out, indent=1) + '\n', encoding='utf-8')
    if problems:
        print(f'FAIL {path}: ' + '; '.join(problems))
        return 1
    if not opts['quiet']:
        print(f'OK {path}: arm64 (subtype 0x{m["cpusubtype"]:x}), {pac} pacibsp, '
              f'{out["darwin"]}, {out["xnu"]}, {len(syms)} symbols, linux64 hooks present')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
