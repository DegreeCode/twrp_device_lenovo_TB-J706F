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


def check_dependencies(files, scratch, tools=()):
    """Check the transitive DT_NEEDED names for core recovery executables."""
    pending = ['system/bin/' + n for n in ('init', 'adbd', 'recovery', 'linker64', *tools)]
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


def check_dynamic_partitions(files, usb_otg):
    require(b'ro.boot.dynamic_partitions=true\n' in files['prop.default'], 'dynamic partitions')
    require(b'service lpdumpd /system/bin/lpdumpd' in files['system/etc/init/lpdumpd.rc'],
            'lpdump binder service')
    manager = files['system/etc/init/servicemanager.rc']
    require(b'start servicemanager' in manager and
            b'service servicemanager /system/bin/servicemanager' in manager,
            'automatic Binder service manager startup')
    fstab = files['system/etc/recovery.fstab']
    if usb_otg:
        require(fstab == (ROOT / 'recovery/recovery.fstab').read_bytes(), 'recovery fstab')
    else:
        require(hashlib.sha256(fstab).hexdigest() ==
                'be938d0e8515a27e661a31d3f995b749aae994fa18f7614da1d1e9d947d90638',
                'Alpha 4 recovery fstab')
    check_partition_map(fstab.decode(), usb_otg)
    print('Verified active-slot fstab, logical mount policy, lpdump and fastbootd.')


def check_partition_map(text, usb_otg=False):
    logical = {'system', 'system_ext', 'vendor', 'product'}
    physical = {'boot', 'recovery', 'dtbo', 'vbmeta', 'vbmeta_system'}
    seen = set()
    for line in text.splitlines():
        fields = line.split('#', 1)[0].split()
        if not fields:
            continue
        if usb_otg and fields[0].startswith('/devices/'):
            device, mount, fs, options, flags = fields
            name = 'usb-otg'
            require(device == '/devices/platform/soc/a600000.ssusb/a600000.dwc3/xhci-hcd.0.auto*'
                    and mount == '/usb-otg' and fs == 'vfat', 'USB host controller')
            require(options == 'ro,nosuid,nodev' and
                    flags == 'wait,removable,storage,backup=0,wipeingui=0,canbewiped=0',
                    'USB OTG mount policy')
        elif fields[0] in logical:
            name, mount, fs, options, flags = fields
            require(mount == '/' + name and fs == 'ext4', name)
            require(options == 'ro,noload', 'read-only mount required for ' + name)
            require(set(flags.split(',')) == {'wait', 'logical', 'slotselect', 'backup=0',
                                              'wipeingui=0', 'canbewiped=0'}, name)
        else:
            mount, fs, device, flags = fields
            name = mount.removeprefix('/')
            if name == 'external_sd':
                require(fs == 'vfat' and device == '/dev/block/mmcblk1p1'
                        and 'fsflags=ro,' in flags, 'microSD')
            else:
                require(name in physical and fs == 'emmc', mount)
                require(device == '/dev/block/by-name/' + name, device)
                require(flags == 'flags=slotselect;flashimg=0;backup=0', name)
        require(name not in seen, 'duplicate ' + name)
        seen.add(name)
    expected = logical | physical | {'external_sd'}
    if usb_otg:
        expected.add('usb-otg')
    require(seen == expected, 'incomplete partition map')


def check_usb(files):
    rc = files['init.recovery.qcom.rc']
    require(rc == (ROOT / 'recovery/root/init.recovery.qcom.rc').read_bytes(), 'USB init')
    require(b'libtwrpmtp-ffs.so' in files['system/bin/recovery'], 'MTP linkage')
    for entry in (b'functions/mtp.gs0', b'functions/ffs.adb', b'sys.usb.config=mtp,adb',
                  b'sys.usb.ffs.ready=1', b'idProduct 0x4EE2', b'configs/b.1/f2'):
        require(entry in rc, 'missing ' + entry.decode())
    for mode in ('adb', 'sideload', 'fastboot'):
        require(('sys.usb.config=' + mode).encode() in files['system/etc/init/hw/init.rc'],
                'missing USB mode ' + mode)
    print('Verified MTP with ADB, sideload, fastboot and the USB OTG mount policy.')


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
    if args.version != 'alpha2':
        check_alpha3(files)
    else:
        require(files.get('twres/portrait.xml'), 'Alpha 2 portrait layout')
    tools = ('lpdump', 'lpdumpd', 'servicemanager', 'fastbootd') if args.version in ('alpha4', 'alpha5') else ()
    check_dependencies(files, tmp / 'elf', tools)
    props = files['prop.default']
    require(b'ro.product.vendor.device=J706F\n' in props, 'device')
    require(b'ro.build.ab_update=true\n' in props, 'A/B configuration')
    require(b'sweet' not in props and b'sweet,sweetin' not in recovery, 'donor identifiers')
    if args.version == 'alpha5':
        check_usb(files)
    else:
        require(hashlib.sha256(files['init.recovery.qcom.rc']).hexdigest() ==
                '6010e65174aef1ccb13f906ff92e694b0009309e6e13b73e39dbf95c3e99bd0a',
                'Alpha 2-4 USB init')
    if args.version in ('alpha4', 'alpha5'):
        check_dynamic_partitions(files, usb_otg=args.version == 'alpha5')
    else:
        require(hashlib.sha256(files['system/etc/recovery.fstab']).hexdigest() ==
                'a25cc17bd3fd45636a56314faddd878c8ebd88d7dcc4fe38cafc279e6e316fb9',
                'Alpha 2/3 microSD-only fstab')
    require('system/etc/twrp.flags' not in files, 'unexpected mount overrides')
    print('Verified J706F header, kernel, DTB, recovery DTBO, ARM64 binaries, properties and mounts.')
    print(digest(image), args.image.name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', choices=['alpha2', 'alpha3', 'alpha4', 'alpha5'], default='alpha5')
    for option in ('stock', 'image', 'tools'):
        parser.add_argument('--' + option, type=Path, required=True)
    with tempfile.TemporaryDirectory() as directory:
        check(parser.parse_args(), Path(directory))
