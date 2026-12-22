#!/usr/bin/env python3
"""Validate the source-built TB-J706F recovery without connecting a device."""
import argparse
import gzip
import hashlib
import os
import re
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

from build import GOODIX, ROOT, SIZE, STOCK, digest, entries, require


def check_dependencies(files, scratch):
    """Check the transitive DT_NEEDED names for core recovery executables."""
    pending = ['system/bin/' + n for n in ('init', 'adbd', 'recovery', 'linker64')]
    checked = set()
    while pending:
        path = pending.pop()
        if path in checked:
            continue
        checked.add(path)
        data = files[path]
        require(data.startswith(b'\x7fELF'), 'expected ELF at ' + path)
        scratch.write_bytes(data)
        table = subprocess.check_output(['readelf', '-dW', scratch], text=True,
                                        env=dict(os.environ, LC_ALL='C'))
        for lib in re.findall(r'\(NEEDED\).*?\[(.*?)\]', table):
            candidates = [d + lib for d in ('system/lib64/', 'vendor/lib64/', 'lib64/')]
            target = next((p for p in candidates if p in files), None)
            require(target, f'{path} requires missing {lib}')
            pending.append(target)
    print(f'Checked shared library dependencies for {len(checked)} ELF files.')


def check_alpha3(files):
    ui = ET.fromstring(files['twres/ui.xml'])
    resolution = ui.find('./details/resolution')
    require(resolution is not None and resolution.get('width') == '1920'
            and resolution.get('height') == '1200', 'expected a 16:10 landscape theme')
    require(ui.find(".//xmlfile[@name='landscape.xml']") is not None
            and files.get('twres/landscape.xml'), 'landscape layout missing')
    layout = ET.fromstring(files['twres/landscape.xml'])
    require(layout.find(".//page[@name='main2']") is not None, 'missing landscape home page')
    for directory in ('lib/firmware', 'vendor/firmware'):
        config = files.get(directory + '/goodix_cfg_group.bin', b'')
        require(hashlib.sha256(config).hexdigest() == GOODIX, 'Goodix config in ' + directory)
    require(not any(p.endswith('/goodix_firmware.bin') for p in files),
            'unexpected touch controller firmware payload')
    print('Verified landscape theme and both GT7386 configuration paths.')


def check(args, tmp):
    def tool(name, *params):
        return subprocess.check_output([sys.executable, '-B', args.tools / (name + '.py'),
                                        *params], text=True)

    def unpack(path, dest):
        return shlex.split(tool('unpack_bootimg', '--boot_img', path, '--out', dest,
                                '--format=mkbootimg'))

    require(digest(args.stock) == STOCK, 'unexpected stock recovery')
    require(args.image.stat().st_size == SIZE, 'recovery partition size')
    # avbtool resolves the hash descriptor against recovery.img in this directory.
    image = tmp / 'recovery.img'
    shutil.copyfile(args.image, image)
    print(tool('avbtool', 'verify_image', '--image', image))
    original = unpack(args.stock, tmp / 'stock')
    built = unpack(image, tmp / 'source')
    for key in ('--header_version', '--pagesize', '--base', '--kernel_offset',
                '--ramdisk_offset', '--second_offset', '--tags_offset', '--dtb_offset'):
        require(int(original[original.index(key)+1], 0) == int(built[built.index(key)+1], 0), key)
    for key in ('--kernel', '--dtb', '--recovery_dtbo'):
        require(digest(Path(original[original.index(key)+1])) ==
                digest(Path(built[built.index(key)+1])), key)
    cmdline = built[built.index('--cmdline')+1].split()
    for token in original[original.index('--cmdline')+1].split():
        if not token.startswith('buildvariant='):
            require(token in cmdline, token)
    rd = Path(built[built.index('--ramdisk')+1])
    files = {n: b for n, _, b in entries(gzip.decompress(rd.read_bytes()))}
    for name in ('init', 'adbd', 'recovery'):
        elf = files['system/bin/' + name]
        require(elf[:5] == b'\x7fELF\x02' and elf[18:20] == b'\xb7\0', name)
    require(files['init'] == b'/system/bin/init', 'init symlink')
    for path in ('twres/ui.xml', 'init.recovery.service.rc'):
        require(files[path], path)
    recovery = files['system/bin/recovery']
    require(('3.7.1_12-J706F-' + args.version).encode() in recovery, 'TWRP build identifier')
    if args.version == 'alpha3':
        check_alpha3(files)
    else:
        require(files.get('twres/portrait.xml'), 'Alpha 2 portrait layout')
    check_dependencies(files, tmp / 'elf')
    props = files['prop.default']
    require(b'ro.product.vendor.device=J706F\n' in props, 'device')
    require(b'ro.build.ab_update=true\n' in props, 'A/B configuration')
    require(b'sweet' not in props and b'sweet,sweetin' not in recovery, 'donor identifiers')
    for path, src in [('init.recovery.qcom.rc', 'root/init.recovery.qcom.rc'),
                      ('system/etc/recovery.fstab', 'recovery.fstab')]:
        require(files[path] == (ROOT / 'recovery' / src).read_bytes(), path)
    require('system/etc/twrp.flags' not in files, 'unexpected mount overrides')
    print('Verified J706F header, kernel, DTB, recovery DTBO, ARM64 binaries, properties and mounts.')
    print(digest(image), args.image.name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', choices=['alpha2', 'alpha3'], default='alpha3')
    for option in ('stock', 'image', 'tools'):
        parser.add_argument('--' + option, type=Path, required=True)
    with tempfile.TemporaryDirectory() as directory:
        check(parser.parse_args(), Path(directory))
