#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Give a static kernel a non-empty __TEXT,__thread_starts that still says "no fixups".

xnu-ko refuses to load an image whose __thread_starts section is shorter than 4
bytes (macho_rebase(): `if (!img->thread_starts || !mh_vm) -ENOEXEC` then
`thread_starts_size < 4 -ENOEXEC`).  A statically linked kernel has no chained
fixups at all - ld64 emits the section empty (addr set, size 0) - so the loader
rejects a perfectly good image with ENOEXEC ("threaded fixups applied ... 0xfffffffffffffff8").

Four bytes are enough: macho_rebase() reads ts[0] only to pick the step and then
walks ts[1..] up to the section end, so a one-word section applies nothing.  XNU
itself skips rebase_threaded_starts() entirely when linux64_hook is set.

The word is written into the tail of __LINKEDIT (part of the loaded image) and
the section header is repointed at it.
"""

import argparse
import struct
import sys

LC_SEGMENT_64 = 0x19
MH_MAGIC_64 = 0xfeedfacf


def walk(raw):
    ncmds = struct.unpack_from('<I', raw, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', raw, off)
        yield off, cmd, size
        off += size


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('image')
    ap.add_argument('--output')
    args = ap.parse_args(argv)

    raw = bytearray(open(args.image, 'rb').read())
    if struct.unpack_from('<I', raw, 0)[0] != MH_MAGIC_64:
        sys.exit('%s: not a 64-bit Mach-O' % args.image)

    section = None
    segments = {}
    text_sections = []
    for off, cmd, size in walk(raw):
        if cmd != LC_SEGMENT_64:
            continue
        name = raw[off + 8:off + 24].rstrip(b'\0').decode()
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<QQQQ', raw, off + 24)
        segments[name] = (vmaddr, vmsize, fileoff, filesize)
        nsects = struct.unpack_from('<I', raw, off + 64)[0]
        for i in range(nsects):
            s = off + 72 + i * 80
            if name == '__TEXT':
                sect_addr, sect_size = struct.unpack_from('<QQ', raw, s + 32)
                if sect_size:
                    text_sections.append((sect_addr, sect_size))
            if raw[s:s + 16].rstrip(b'\0') == b'__thread_starts':
                section = s
    if section is None:
        sys.exit('%s: no __TEXT,__thread_starts section' % args.image)
    if '__TEXT' not in segments:
        sys.exit('%s: no __TEXT segment' % args.image)

    addr, size = struct.unpack_from('<QQ', raw, section + 32)
    file_off = struct.unpack_from('<I', raw, section + 48)[0]
    if size >= 4:
        print('already %d bytes at %#x; nothing to do' % (size, addr))
        return 0

    # The section has to stay inside its own segment, so take a >= 4 byte hole in
    # __TEXT itself (linker alignment padding): the last one is the tail gap after
    # the final section.
    tva, tvs, tfo, tfs = segments['__TEXT']
    sizeofcmds = struct.unpack_from('<I', raw, 20)[0]
    header_end = tva + sizeofcmds
    items = sorted(text_sections)
    holes = []
    prev_end = tva
    for a, sz in items:
        if a - prev_end >= 4:
            holes.append(prev_end)
        prev_end = max(prev_end, a + sz)
    if tva + tvs - prev_end >= 4:
        holes.append(prev_end)
    usable = [h for h in holes if h >= header_end]
    if usable:
        hole = usable[-1]
        target_va = (hole + 3) & ~0x3   # the loader keys off the section addr: keep it word aligned
        if target_va + 4 > tva + tvs:
            target_va = hole
        target_off = tfo + (target_va - tva)
    else:
        # __TEXT can be tiled edge to edge by its sections. The loader only reads the section's
        # addr/size (macho.c macho_rebase()), so park the one word in the last 32 bytes of
        # __LINKEDIT's file image, which is padding in a static kernel.
        if '__LINKEDIT' not in segments:
            sys.exit('%s: no 4 byte hole in __TEXT and no __LINKEDIT' % args.image)
        lva, lvs, lfo, lfs = segments['__LINKEDIT']
        # The VA has to be word aligned too: the loader keys off the section addr, and
        # __LINKEDIT's vmaddr is not necessarily congruent to its file offset.
        target_off = (lfo + lfs - 32) & ~0x3
        target_off -= ((lva - lfo) & 0x3)
        if target_off < lfo:
            target_off += 4
        target_va = lva + (target_off - lfo)
        print('%s: no gap in __TEXT; placing the word in __LINKEDIT at %#x' % (args.image, target_off))
    struct.pack_into('<I', raw, target_off, 0xffffffff)
    struct.pack_into('<QQ', raw, section + 32, target_va, 4)
    struct.pack_into('<I', raw, section + 48, target_off)

    out = args.output or args.image
    open(out, 'wb').write(bytes(raw))
    print('%s: __thread_starts %#x size 4 (was size %d at %#x), word %#x = 0xffffffff'
          % (out, target_va, size, addr, target_off))
    return 0


if __name__ == '__main__':
    sys.exit(main())
