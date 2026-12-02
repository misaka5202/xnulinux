#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Link the ported kernel into an empty kernel collection (MH_FILESET) and check it, so that a build log says whether
# kc linking works on this kernel instead of leaving it to the first boot. Nothing of a vendor's kernelcache is read:
# the template comes from scripts/free-kc/layout.json and XNU's own config/System.kext/PlugIns (mk-template.py).
#
#   link-8796-kc.sh XNU_SRC KERNEL.macho OUT_DIR [VERSION]
#
# XNU_SRC is the kernel tree (for the com.apple.kpi.* Info.plists), KERNEL.macho the linked kernel (mach.*.unstripped
# from the build), VERSION defaults to 8796.121.2. Writes OUT_DIR/kc8796.bin (gem: kernel only, no kexts yet) and
# OUT_DIR/kc8796.verify.json, and exits non-zero if the kernel does not fit the layout or the collection does not pass
# scripts/free-kc/verify-kc.py.
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
XNU_SRC=${1:?usage: link-8796-kc.sh XNU_SRC KERNEL.macho OUT_DIR [VERSION]}
KERNEL=${2:?missing KERNEL.macho}
OUT=${3:?missing OUT_DIR}
VERSION=${4:-8796.121.2}
LAYOUT=$HERE/layout.json

# python3 is a Store stub on some hosts (it exits 49): take the first interpreter that actually runs.
PY=${PYTHON:-}
if [ -z "$PY" ]; then
  for c in python3 python; do
    if "$c" -c 'pass' >/dev/null 2>&1; then PY=$c; break; fi
  done
fi
[ -n "$PY" ] || { echo "link-8796-kc.sh: no working python; set PYTHON" >&2; exit 1; }

mkdir -p "$OUT"
echo "=== kernel-slots: does the kernel fit the collection's segments?"
"$PY" "$HERE/kernel-slots.py" "$LAYOUT" "$KERNEL"

echo "=== mk-template: an empty MH_FILESET from layout.json + XNU's kpi Info.plists"
"$PY" "$HERE/mk-template.py" "$LAYOUT" "$XNU_SRC" "$VERSION" "$OUT/kc8796.template.bin"

echo "=== kclink: the kernel into the collection, no kexts yet"
"$PY" "$HERE/../kclink/kclink.py" "$OUT/kc8796.template.bin" "$KERNEL" "$OUT/kc8796.bin"

echo "=== verify-kc: MH_FILESET, segments, prelink info, chained fixups, and the symbols the boot path needs"
"$PY" "$HERE/verify-kc.py" "$OUT/kc8796.bin" \
  --need _aes_encrypt_key128 \
  --need _ccsha256_di \
  --need _bsd_autoconf \
  --json "$OUT/kc8796.verify.json"

ls -l "$OUT/kc8796.bin" "$OUT/kc8796.verify.json"
