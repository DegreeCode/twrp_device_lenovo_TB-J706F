#!/usr/bin/env python3
"""Prepare J706F build inputs from S630601 ROW firmware and share recovery image helpers."""
import argparse
import hashlib
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
STOCK = "dd9f3d87a082d9ec3e7fa5a22c710001bd9e294b72ac45af08fc64874307ed89"
GOODIX = "e31d8835ea287f69343c18a193e5555e582038fc4a5a2a3a150cd7eeff476343"
SIZE = 96 * 1024 * 1024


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


def unpack_bootimg(tools_dir, image_path, out_dir):
    """Unpack an Android boot image and return its mkbootimg arguments."""
    output = subprocess.check_output(
        [sys.executable, '-B', tools_dir / 'unpack_bootimg.py',
         '--boot_img', image_path, '--out', out_dir, '--format=mkbootimg'],
        text=True)
    return shlex.split(output)


def prepare_adbd(project):
    """Apply the device's FunctionFS changes once in a synced TWRP checkout."""
    patch = ROOT / 'patches/adbd.patch'
    require((project / 'daemon/usb.cpp').is_file(), 'missing TeamWin packages/modules/adb')
    command = ['git', '-C', project, 'apply']
    if subprocess.run([*command, '--reverse', '--check', patch],
                      stderr=subprocess.DEVNULL).returncode:
        print('Applying J706F FunctionFS patch to packages/modules/adb')
        subprocess.run([*command, patch], check=True)
        subprocess.run([*command, '--reverse', '--check', patch], check=True)


def prepare(args, tmp):
    require(digest(args.stock) == STOCK, 'expected S630601 ROW recovery A')
    stock = tmp / 'stock'
    unpack_bootimg(args.tools, args.stock, stock)
    pre = ROOT / 'prebuilt'
    cfg = pre / 'goodix_cfg_group.bin'
    source = args.goodix_config or cfg
    require(source.is_file() and digest(source) == GOODIX,
            'supply S630601 /vendor/firmware/goodix_cfg_group.bin with --goodix-config')
    if ROOT.parts[-3:] == ('device', 'lenovo', 'J706F'):
        prepare_adbd(ROOT.parents[2] / 'packages/modules/adb')
    (pre / 'dtb').mkdir(parents=True, exist_ok=True)
    if source.resolve() != cfg.resolve():
        shutil.copyfile(source, cfg)
    for name in ('kernel', 'recovery_dtbo', 'dtb'):
        dest = pre / ('dtb/stock.dtb' if name == 'dtb' else name)
        shutil.copyfile(stock / name, dest)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock', type=Path, required=True)
    parser.add_argument('--tools', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--goodix-config', type=Path, help='Stock GT7386 configuration for --prepare')
    parser.add_argument('--prepare', action='store_true', required=True,
                        help='prepare stock inputs and patch adbd inside a synced TWRP tree')
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.out) as directory:
        prepare(args, Path(directory))
