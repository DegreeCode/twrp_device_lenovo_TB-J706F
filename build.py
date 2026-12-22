#!/usr/bin/env python3
"""Build a local UI probe or prepare the J706F source tree. No device access."""
import argparse
import gzip
import hashlib
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent
STOCK = "dd9f3d87a082d9ec3e7fa5a22c710001bd9e294b72ac45af08fc64874307ed89"
TWRP = "e92968a9ab9575ddb7a7efe257083f93e811c91911b6ad3dd8ce63df82c5d174"
GOODIX = "e31d8835ea287f69343c18a193e5555e582038fc4a5a2a3a150cd7eeff476343"
SIZE = 96 * 1024 * 1024
SKIP = {
    "system/etc/init/lpdumpd.rc", "ueventd.qcom.rc",
    "system/etc/twrp.flags", "ramdisk-files.txt", "ramdisk-files.sha256sum",
    "system/bin/overrideprops.sh", "system/bin/variant-script.sh",
    "system/bin/prepdecrypt.sh", "system/bin/vendor.qti.hardware.vibrator.service",
    "system/bin/qseecomd", "system/bin/android.hardware.gatekeeper@1.0-service-qti",
    "system/bin/android.hardware.keymaster@4.1-service-qti",
    "system/etc/init/keystore2.rc", "init.recovery.qcom_decrypt.rc",
    "init.recovery.qcom_decrypt.fbe.rc",
}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(path):
    with path.open('rb') as stream:
        h = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1048576), b''):
            h.update(chunk)
        return h.hexdigest()


def entries(raw):
    """Read newc in memory. Never follow or extract ramdisk symlinks."""
    pos = 0
    seen = set()
    while True:
        require(raw[pos:pos+6] == b'070701', 'invalid newc header')
        header = raw[pos:pos+110]
        size = int(header[54:62], 16)
        end = pos + 110 + int(header[94:102], 16)
        name = raw[pos+110:end-1].decode()
        require(name not in seen and raw[end-1] == 0, 'invalid newc name')
        seen.add(name)
        start = (end + 3) & ~3
        require(start + size <= len(raw), 'truncated newc entry')
        yield name, raw[pos:start], raw[start:start+size]
        pos = (start + size + 3) & ~3
        if name == 'TRAILER!!!':
            require(not any(raw[pos:]), 'unexpected trailing ramdisk')
            return


def adapt(name, body):
    if name == 'init.recovery.usb.rc':
        return b'# Use the standard ADB gadget in system/etc/init/hw/init.rc.\n'
    if name == 'init.recovery.qcom.rc':
        return (ROOT / 'recovery/root' / name).read_bytes()
    if name == 'system/etc/recovery.fstab':
        return (ROOT / 'recovery/recovery.fstab').read_bytes()
    if name == 'prop.default':
        props = body.decode()
        for old, new in [('sweet', 'J706F'), ('Xiaomi', 'Lenovo'), ('Redmi', 'Lenovo'),
                         ('M2101K6G', 'Lenovo TB-J706F')]:
            props = props.replace(old, new)
        return props.encode()
    if name == 'vendor/etc/vintf/manifest.xml':
        root = ET.fromstring(body)
        for hal in root.findall('hal'):
            if 'xiaomi' in hal.findtext('name', '').lower():
                root.remove(hal)
        return ET.tostring(root)
    return body


def repack(ramdisk):
    out = bytearray()
    for name, header, body in entries(gzip.decompress(ramdisk.read_bytes())):
        if name in SKIP or name.startswith(('vendor/firmware/', 'vendor/etc/vintf/manifest/')):
            continue
        body = adapt(name, body)
        out.extend(header[:54] + b'%08x' % len(body) + header[62:])
        out.extend(body)
        out.extend(bytes(-len(body) % 4))
    out.extend(bytes(-len(out) % 512))
    return gzip.compress(bytes(out), compresslevel=6, mtime=0)


def validate(ramdisk):
    files = {n: b for n, _, b in entries(gzip.decompress(ramdisk.read_bytes()))}
    require(not SKIP.intersection(files), 'unexpected donor config')
    require(files['init'] == b'/system/bin/init', 'invalid init')
    for name in ('init', 'adbd', 'recovery'):
        elf = files['system/bin/' + name]
        require(elf[:5] == b'\x7fELF\x02' and elf[18:20] == b'\xb7\0', name)
    require(b'3.7.1_12-0' in files['system/bin/recovery'], 'TWRP version')
    require(b'ro.product.vendor.device=J706F\n' in files['prop.default'], 'device')
    for name in ('system/etc/recovery.fstab', 'init.recovery.qcom.rc'):
        require(files[name] == adapt(name, b''), name)
    lines = [s.split() for s in files['system/etc/recovery.fstab'].splitlines()
             if s.strip() and not s.startswith(b'#')]
    require(len(lines) == 1 and lines[0][2] == b'/dev/block/mmcblk1p1', 'unexpected mount')
    require(b'fsflags=ro,' in lines[0][3], 'expected read-only microSD')
    for name, body in files.items():
        if name.endswith('.rc'):
            require(b'by-name/' not in body and b'qcom_decrypt' not in body, name)


def build(args, tmp):
    def tool(name, *params):
        return subprocess.check_output([sys.executable, '-B', args.tools / (name + '.py'),
                                        *params], text=True)

    def unpack(image, dest):
        return shlex.split(tool('unpack_bootimg', '--boot_img', image, '--out', dest,
                                '--format=mkbootimg'))

    require(digest(args.stock) == STOCK, 'expected S630601 ROW recovery A')
    stock = tmp / 'stock'
    options = unpack(args.stock, stock)
    if args.prepare:
        pre = ROOT / 'prebuilt'
        cfg = pre / 'goodix_cfg_group.bin'
        source = args.goodix_config or cfg
        require(source.is_file() and digest(source) == GOODIX,
                'supply S630601 /vendor/firmware/goodix_cfg_group.bin with --goodix-config')
        (pre / 'dtb').mkdir(parents=True, exist_ok=True)
        if source.resolve() != cfg.resolve():
            shutil.copyfile(source, cfg)
        for name in ('kernel', 'recovery_dtbo', 'dtb'):
            dest = pre / ('dtb/stock.dtb' if name == 'dtb' else name)
            shutil.copyfile(stock / name, dest)
        return
    require(digest(args.donor) == TWRP, 'unexpected TWRP donor')
    donor = tmp / 'donor'
    unpack(args.donor, donor)
    rd = tmp / 'ramdisk'
    rd.write_bytes(repack(donor / 'ramdisk'))
    options[options.index('--ramdisk') + 1] = str(rd)
    image = tmp / 'recovery.img'
    tool('mkbootimg', *options, '--output', image)
    tool('avbtool', 'add_hash_footer', '--image', image, '--partition_name', 'recovery',
         '--partition_size', str(SIZE), '--hash_algorithm', 'sha256', '--salt', digest(image))
    require(image.stat().st_size == SIZE, 'partition size')
    print(tool('avbtool', 'verify_image', '--image', image))
    check = tmp / 'check'
    result = unpack(image, check)
    for flag in ('--kernel', '--ramdisk', '--dtb', '--recovery_dtbo'):
        idx = options.index(flag) + 1
        require(digest(Path(result[idx])) == digest(Path(options[idx])), flag)
        result[idx] = options[idx]
    require(result == options, 'boot header mismatch')
    validate(check / 'ramdisk')
    final = args.out / 'twrp-J706F-3.7.1-alpha1-probe.img'
    image.replace(final)
    checksum = f'{digest(final)}  {final.name}\n'
    final.with_suffix('.img.sha256').write_text(checksum)
    print(checksum)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock', type=Path, required=True)
    parser.add_argument('--tools', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--goodix-config', type=Path, help='Stock GT7386 configuration for --prepare')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--prepare', action='store_true')
    mode.add_argument('--donor', type=Path)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.out) as directory:
        build(args, Path(directory))
