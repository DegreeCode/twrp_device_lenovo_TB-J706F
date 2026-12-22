#!/bin/bash
# From a disposable TWRP source root, after building recovery.img:
# bash device/lenovo/J706F/tests/virt/build-peer.sh /path/to/lab-minadbd
# Pass this separate executable to run.py --peer. Never package it for hardware.
set -eo pipefail
[[ $# == 1 && ! -e "$1" && ! -L "$1" ]] || exit 2
dest=$(realpath -m "$1")
here=$(cd "$(dirname "$0")" && pwd)
src=bootable/recovery/minadbd/minadbd.cpp
bin=out/target/product/J706F/recovery/root/system/bin/minadbd
test -f "$src" && test -f "$bin" || exit 2
test -z "${OUT_DIR:-}" || exit 2
tmp=$(mktemp -d out/peer.XXXXXXXX)
cp "$src" "$tmp/original.cpp"
cp "$bin" "$tmp/original.bin"
restore() {
    cp "$tmp/original.cpp" "$src"
    cp "$tmp/original.bin" "$bin"
    rm "$tmp/original.cpp" "$tmp/original.bin"
    rmdir "$tmp"
}
trap restore EXIT
python3 - "$src" "$here/mock-host.inc" <<'PY'
import sys
from pathlib import Path

p, fixture = map(Path, sys.argv[1:])
s = p.read_text()
if s.count("  usb_init();") != 1 or s.count("int main(") != 1:
    raise SystemExit("Unexpected minadbd entry point")
p.write_text(s.replace("int main(", fixture.read_text() + "\nint main(")
             .replace("  usb_init();", "  return serve_fixture();"))
PY
export ALLOW_MISSING_DEPENDENCIES=true
(source build/envsetup.sh; lunch twrp_J706F-eng; m -j2 minadbd)
grep -aFq '/tmp/lab.trace' "$bin"
cp "$bin" "$dest"
