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


HEALTH_IMPL = 'system/lib64/hw/android.hardware.health@2.0-impl-2.1.so'
HEALTH_SERVICE = 'android.hardware.health@2.1-service'
BOOT_HAL = 'system/lib64/hw/android.hardware.boot@1.0-impl-j706f.so'


def check_boot_control(files, scratch):
    impl = files.get(BOOT_HAL, b'')
    require(impl[:5] == b'\x7fELF\x02' and impl[18:20] == b'\xb7\0', 'Boot Control ARM64 implementation')
    require(b'ro.boot.slot_suffix' in impl and b'/dev/block/sde' in impl, 'J706F slot sources')
    require(b'/dev/block/by-name/misc' not in impl, 'unexpected misc boot control')
    scratch.write_bytes(impl)
    symbols = subprocess.check_output(['readelf', '--dyn-syms', '-W', scratch], text=True)
    require(re.search(r'FUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+HIDL_FETCH_IBootControl$', symbols, re.M),
            'missing Boot Control HAL factory')
    rc = files['system/etc/init/android.hardware.boot@1.2-service.rc']
    require(b'interface android.hardware.boot@1.0::IBootControl default' in rc, 'Boot HAL service')
    print('Verified J706F Boot Control implementation, exported factory and service.')


def check_dependencies(files, scratch, tools=(), extra_paths=()):
    """Check the transitive DT_NEEDED names for core recovery executables."""
    pending = ['system/bin/' + n for n in ('init', 'adbd', 'recovery', 'linker64', *tools)]
    pending.extend(extra_paths)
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


def check_dynamic_partitions(files, usb_otg, media, backups, flash_os=False,
                             writable_media=False):
    require(b'ro.boot.dynamic_partitions=true\n' in files['prop.default'], 'dynamic partitions')
    require(b'service lpdumpd /system/bin/lpdumpd' in files['system/etc/init/lpdumpd.rc'],
            'lpdump binder service')
    manager = files['system/etc/init/servicemanager.rc']
    require(b'start servicemanager' in manager and
            b'service servicemanager /system/bin/servicemanager' in manager,
            'automatic Binder service manager startup')
    fstab = files['system/etc/recovery.fstab']
    if media:
        expected = (ROOT / 'recovery/recovery.fstab').read_bytes()
        if not writable_media:
            expected = expected.replace(b'rw,nosuid,nodev', b'ro,nosuid,nodev')
        if not backups:
            require(hashlib.sha256(fstab).hexdigest() ==
                    'c924f88e57669a1be762fc5efa664bc3dfcfb9c185bebc0771f51c9f3ae4e4a8', 'pre-backup recovery fstab')
        else:
            require(fstab == expected, 'recovery fstab')
        require('system/bin/exfat-fuse' not in files, 'expected the kernel exFAT driver')
    elif usb_otg:
        require(hashlib.sha256(fstab).hexdigest() ==
                '4f3db4b89370fa889a4c7365615a693a7265691c722747f27fd0544a206dc340',
                'Alpha 5 recovery fstab')
    else:
        require(hashlib.sha256(fstab).hexdigest() ==
                'be938d0e8515a27e661a31d3f995b749aae994fa18f7614da1d1e9d947d90638',
                'Alpha 4 recovery fstab')
    check_partition_map(fstab.decode(), usb_otg, media, backups, flash_os,
                        writable_media=writable_media)
    print('Verified active-slot fstab, logical mount policy, lpdump and fastbootd.')


def check_partition_map(text, usb_otg=False, media=False, backups=False, flash_os=False,
                        writable_media=False):
    logical = {'system', 'system_ext', 'vendor', 'product'}
    physical = {'boot', 'recovery', 'dtbo', 'vbmeta', 'vbmeta_system'}
    seen = set()
    for line in text.splitlines():
        fields = line.split('#', 1)[0].split()
        if not fields:
            continue
        if usb_otg and fields[0].startswith('/devices/'):
            device, mount, fs, options, flags = fields
            hosts = {'/devices/platform/soc/a600000.ssusb/a600000.dwc3/xhci-hcd.0.auto*': '/usb-otg'}
            if media:
                hosts['/devices/platform/soc/8804000.sdhci/mmc_host/mmc0/*'] = '/external_sd'
            require(hosts.get(device) == mount and fs == 'vfat', 'unexpected removable host')
            name = mount.removeprefix('/')
            expected_options = 'rw,nosuid,nodev' if writable_media else 'ro,nosuid,nodev'
            require(options == expected_options and
                    flags == 'wait,removable,storage,backup=0,wipeingui=0,canbewiped=0',
                    'removable mount policy')
        elif fields[0] in logical:
            name, mount, fs, options, flags = fields
            require(mount == '/' + name and fs == 'ext4', name)
            require(options == 'ro,noload', 'read-only mount required for ' + name)
            require(set(flags.split(',')) == {'wait', 'logical', 'slotselect', 'backup=0',
                                              'wipeingui=0', 'canbewiped=0'}, name)
        else:
            mount, fs, device, flags = fields
            name = mount.removeprefix('/')
            if name == 'external_sd' and not media:
                require(fs == 'vfat' and device == '/dev/block/mmcblk1p1'
                        and 'fsflags=ro,' in flags, 'microSD')
            else:
                require(name in physical and fs == 'emmc', mount)
                require(device == '/dev/block/by-name/' + name, device)
                flashimg = int(flash_os and name in ('boot', 'recovery', 'dtbo'))
                backup = int(backups or flash_os)
                require(flags == f'flags=slotselect;flashimg={flashimg};backup={backup}',
                        name)
        require(name not in seen, 'duplicate ' + name)
        seen.add(name)
    expected = logical | physical | {'external_sd'}
    if usb_otg:
        expected.add('usb-otg')
    require(seen == expected, 'incomplete partition map')


def check_health(files):
    rc = files['init.recovery.qcom.rc']
    require(b'on property:hwservicemanager.ready=true\n    start health-hal-2-1\n' in rc,
            'Health HAL startup trigger')
    service = files['system/etc/init/' + HEALTH_SERVICE + '.rc']
    require(b'service health-hal-2-1 /system/bin/' + HEALTH_SERVICE.encode() + b'\n' in service,
            'Health HAL 2.1 service definition')
    require(b'start hwservicemanager' in files['system/etc/init/hwservicemanager.rc'],
            'hardware service manager startup')
    print('Verified Health HAL 2.1 startup and service definition.')


def check_usb(files, health):
    rc = files['init.recovery.qcom.rc']
    if health:
        require(rc == (ROOT / 'recovery/root/init.recovery.qcom.rc').read_bytes(), 'device init')
    else:
        require(hashlib.sha256(rc).hexdigest() ==
                'f61053f5a1874641018c2119503d5d00f60a9432682efc683c608f3d3ebca24c',
                'Alpha 5 through Beta 1-4 USB init')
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
    beta = int(args.version.rsplit('-', 1)[1]) if args.version.startswith('beta1-') else 0
    beta2 = int(args.version.rsplit('-', 1)[1]) if args.version.startswith('beta2-') else 0
    beta3 = int(args.version.rsplit("-", 1)[1]) if args.version.startswith("beta3-") else 0
    beta4 = int(args.version.rsplit("-", 1)[1]) if args.version.startswith("beta4-") else 0
    beta5 = int(args.version.rsplit("-", 1)[1]) if args.version.startswith("beta5-") else 0
    beta6 = int(args.version.rsplit("-", 1)[1]) if args.version.startswith("beta6-") else 0
    v1_0 = args.version in ("v1.0", "v1.0.1", "v1.0.2", "v1.1.0")
    v1_0_1 = args.version in ("v1.0.1", "v1.0.2", "v1.1.0")
    v1_0_2 = args.version in ("v1.0.2", "v1.1.0")
    v1_1 = args.version == "v1.1.0"
    if v1_0:
        beta6 = 3
    if v1_0_1:
        require(b'J706F: CPU thermal sensor ready' in recovery,
                'missing J706F CPU thermal sensor')
    if v1_0_2:
        require(files.get('twres/languages/ko.xml') ==
                (ROOT / 'recovery/root/twres/languages/ko.xml').read_bytes(),
                'missing or mismatched Korean language pack')
        require(bool(files.get('twres/fonts/DroidSansFallback.ttf')),
                'missing CJK/Hangul fallback font for Korean language pack')
    if beta6 >= 1:
        beta5 = 2
    if beta5 >= 1:
        beta4 = 4
    if beta4:
        beta3 = 14
    if beta3:
        beta2 = 10
    if beta2:
        beta = 11  # Keep the complete Beta 1 suite.
        require(b'J706F: restore destination denied' in recovery and
                b'J706F: RAM target denied' in recovery, 'missing restore write policy')
    if beta2 >= 2:
        require(b'J706F: incompatible boot backup' in recovery and
                b'J706F: boot backup identity unavailable' in recovery, 'missing backup identity')
    if beta2 >= 3:
        require(b'J706F: image operation denied' in recovery and
                b'J706F: staged boot image in RAM only' in recovery, 'missing image gate')
    if beta2 >= 4:
        require(b'J706F: OTA envelope verified' in recovery and
                b'J706F: ZIP installation blocked by read-only policy' in recovery,
                'missing read-only OTA gate')
    if beta2 >= 9:
        require(b'J706F: OTA requires installed device state' in recovery, 'OTA compatibility policy')
    if beta3 >= 13:
        require(b'J706F: protected 33 ROW partitions including factory state' in recovery,
                'missing ROW factory partition guard')
    if beta3 >= 2:
        require(b'J706F: ignoring protected data entry' in recovery, 'missing data isolation')
    media = beta > 0 or args.version in ('alpha5-media1', 'alpha5-media2')
    if beta or args.version == 'alpha5-media2':
        require(b'J706F: preserving block read-only flags' in recovery, 'block protection')
    if beta:
        require(b'J706F: internal block devices protected' in recovery, 'missing internal write guard')
    if beta >= 8:
        require(b'J706F: internal block devices protected including persist' in recovery,
                'missing persist protection')
    if beta >= 9:
        for marker in (b'J706F: raw backup incomplete', b'J706F: raw sync failed',
                       b'J706F: refusing interrupted backup set',
                       b'J706F: raw restore interrupted'):
            require(marker in recovery, 'missing raw I/O check ' + marker.decode())
        require('io-fault' not in files and 'io-test.sh' not in files, 'guest fault test in recovery')
    if beta >= 2:
        require(b'J706F: requiring SHA-256 backup digests' in recovery, 'missing backup policy')
    if beta >= 3:
        require(b'J706F: raw restore size mismatch' in recovery and
                b'J706F: missing or invalid raw restore digest' in recovery, 'missing restore policy')
    if beta >= 4:
        require(b'J706F: sideload install result=' in recovery, 'missing sideload handler')
        daemon = files['system/bin/minadbd']
        require(b'DONEDONE' in daemon and b'/tmp/lab.trace' not in daemon, 'unexpected test peer')
    usb_otg = media or args.version in ('alpha5', 'alpha5-hal1')
    dynamic = usb_otg or args.version == 'alpha4'
    tools = ('lpdump', 'lpdumpd', 'servicemanager', 'fastbootd') if dynamic else ()
    extra_paths = ()
    if media:
        tools += ('mount.ntfs',)
    if media or args.version == 'alpha5-hal1':
        check_boot_control(files, tmp / 'elf')
        tools += ('android.hardware.boot@1.2-service',)
        extra_paths = (BOOT_HAL,)
    if beta >= 6:
        hal = files[BOOT_HAL]
        for token in (b'ro.boot.j706f_lab', b'/tmp/j706f-gpt.new', b'liblp.so',
                      b'J706F recovery boot control is read-only'):
            require(token in hal, 'missing slot guard ' + token.decode())
        for path in ('slot-client', 'slot-test.sh', 'gpt-initial', 'mock-lun'):
            require(path not in files, 'guest fixture in recovery ' + path)
    if beta >= 7:
        require('ui-target' not in files and b'property.lab.slot.' not in files['twres/landscape.xml'],
                'guest slot UI probe in recovery')
    if beta >= 11:
        require(b'J706F: recovery clock from' in recovery and b'JST-9;JSTDT' in recovery,
                'missing recovery clock fix')
        calibration = ROOT / 'prebuilt/j706f-rtc'
        if calibration.is_file() and (not beta2 or "j706f-rtc" in files):
            raw = calibration.read_bytes()
            require(re.fullmatch(rb'[0-9]{1,10} [0-9]{10}\n', raw) and files.get('j706f-rtc') == raw,
                    'invalid or mismatched RTC calibration')
        else:
            require('j706f-rtc' not in files, 'unexpected device calibration')
    if beta >= 5:
        check_health(files)
        tools += (HEALTH_SERVICE, 'hwservicemanager')
        extra_paths += (HEALTH_IMPL,)
    if beta3 >= 3:
        tools += ('j706f-fbe',)
        require(b'libfscrypttwrp.so' in files['system/bin/j706f-fbe'],
                'missing fscrypt parser dependency')
    if beta3 >= 4:
        for dep in (b'libbinder_ndk.so', b'libhidlbase.so', b'AServiceManager_checkService'):
            require(dep in files['system/bin/j706f-fbe'], 'missing passive HAL discovery')
    if beta3 >= 8:
        vendor_pins = (ROOT / 'recovery/root/j706f-row.sha256').read_bytes()
        require(files['system/etc/j706f-row.sha256'] == vendor_pins, 'unexpected ROW pins')
        for line in vendor_pins.decode().splitlines():
            digest_hex, name = line.split()
            require(len(digest_hex) == 64 and name.lstrip('/') not in files,
                    'vendor service must not be embedded')
        extra_paths += tuple('system/lib64/' + name + '.so' for name in (
            'android.hardware.gatekeeper@1.0', 'android.hardware.keymaster@4.0',
            'android.hardware.keymaster@4.1', 'android.hidl.allocator@1.0',
            'android.hidl.memory@1.0', 'libhidlmemory', 'libion'))
    if beta3 >= 9:
        require(files["system/etc/j706f-security.sh"] ==
                (ROOT / "recovery/root/j706f-security.sh").read_bytes(), "missing service gate")
        for name in ("qsee", "keymaster", "gatekeeper"):
            require(re.search(r"^service j706f-" + name + r" /vendor/bin/hw/[^\n]+\n    disabled\n    oneshot",
                              files["init.recovery.qcom.rc"].decode(), re.M), "automatic vendor service")
    if beta3 >= 10:
        require(b'hardware_auth_services=' in files["system/bin/j706f-fbe"], "missing HAL health check")
        require("system/bin/j706f-lab-gatekeeper" not in files, "unexpected lab binary")
    if beta3 >= 11:
        tools += ("j706f-stage",)
        require(b'J706F: export unavailable' in files["system/bin/j706f-stage"], "missing export gate")
    if beta3 >= 14:
        require(files["system/etc/j706f-qseecomd.sh"] ==
                (ROOT / "recovery/root/j706f-qseecomd.sh").read_bytes(), "missing qseecomd wrapper")
        require(re.search(r"^service j706f-qseecomd /system/bin/sh /system/etc/j706f-qseecomd\.sh\n    disabled\n    oneshot",
                          files["init.recovery.qcom.rc"].decode(), re.M), "automatic qseecomd service")
        extra_paths += ("system/lib64/libxml2.so",)
    if beta4 >= 1:
        tools += ("j706f-decrypt",)
        require(b'J706F: /data read-only safety check failed' in files["system/bin/j706f-decrypt"],
                "missing decrypt safety gate")
        props = files["prop.default"]
        require(b'ro.build.version.release=11\n' in props and
                b'ro.build.version.security_patch=2023-08-05\n' in props and
                b'ro.vendor.build.security_patch=2023-08-05\n' in props,
                "missing ROW Keymaster OS/patchlevel props")
    if beta4 >= 2:
        require(files["system/etc/j706f-data.sh"] ==
                (ROOT / "recovery/root/j706f-data.sh").read_bytes(), "missing data session helper")
        require(b'gatekeeper rejected credential' in files["system/bin/j706f-decrypt"],
                "missing synthetic password credential path")
        extra_paths += ("system/lib64/libsqlite.so",)
    if beta4 >= 4:
        require(b'J706F: adding read-only Internal Storage to MTP' in recovery and
                b'J706F: read-only /data unlocked on startup' in recovery,
                "missing GUI read-only FBE and MTP integration")
    if beta5 >= 1:
        require(b'J706F: flashed verified image to ' in recovery and
                b'J706F: restored verified raw partition ' in recovery,
                "missing verified image write policy")
    if beta5 >= 2:
        require(b'J706F: restore folder unavailable' in recovery,
                'missing restore folder gate')
        require(b'J706F: controlled update-binary ZIP allowed' in recovery,
                'missing controlled ZIP policy')
        require(b'J706F: partition protection check failed before ZIP install' in recovery,
                'missing pre-install partition protection')
        require(b'J706F: partition protection check failed after ZIP install' in recovery,
                'missing post-install partition protection')
        require(b'J706F: non-updater ZIP execution denied' in recovery,
                'missing updater ZIP execution gate')
    if beta6 >= 1:
        tools += ("j706f-bootctl",)
        hal = files[BOOT_HAL]
        require(b'J706F: target slot not populated' in hal and
                b'J706F: switched active slot to ' in hal,
                'missing controlled Qualcomm slot switch')
    if beta6 >= 2:
        tools += ("j706f-profile",)
        require(files["system/etc/j706f-profiles.conf"] ==
                (ROOT / "recovery/root/j706f-profiles.conf").read_bytes(),
                "missing security profile manifest")
        profile = files["system/bin/j706f-profile"]
        for marker in (b'row_a11_s630601', b'zui14_a12', b'custom_rom'):
            require(marker in profile,
                    'missing profile marker ' + marker.decode())
        for script in ("system/etc/j706f-security.sh",
                       "system/etc/j706f-data.sh"):
            require(b'j706f-profile' in files[script],
                    'missing profile tool in ' + script)
    if beta6 >= 3:
        tools += ("j706f-wipe",)
        require(b'wipe_policy=ok' in files['system/bin/j706f-wipe'],
                'missing wipe policy tool marker')
        require(b'J706F: wipe blocked on protected partition' in recovery and
                b'J706F: wipe path blocked by protection policy' in recovery and
                b'J706F: controlled factory reset' in recovery and
                b'J706F: controlled format data' in recovery,
                'missing controlled wipe/format policy')
    if v1_1:
        tools += ("update_engine_sideload",)
        zui_pins = (ROOT / "recovery/root/j706f-zui14.sha256").read_bytes()
        require(files["system/etc/j706f-zui14.sha256"] == zui_pins,
                "unexpected ZUI 14 pins")
        zui_lines = zui_pins.decode().splitlines()
        require(len(zui_lines) == 30, "expected 30 ZUI 14 vendor pins")
        for line in zui_lines:
            zui_hex, zui_name = line.split()
            require(re.fullmatch(r"[0-9a-f]{64}", zui_hex) and
                    zui_name.startswith("/vendor/") and
                    zui_name.lstrip("/") not in files,
                    "invalid ZUI 14 vendor pin")
        rc_text = files["init.recovery.qcom.rc"].decode()
        require(re.search(
            r"^service j706f-keymaster-41 /vendor/bin/hw/android\.hardware\.keymaster@4\.1-service-qti\n"
            r"    disabled\n    oneshot\n    user system\n    group system drmrpc\n"
            r"    setenv LD_LIBRARY_PATH /system/lib64:/vendor/lib64:/vendor/lib64/hw\n"
            r"    seclabel u:r:recovery:s0",
            rc_text, re.M), "missing Keymaster 4.1 service")
        require(b"J706F: controlled A/B payload.bin OTA allowed" in recovery,
                "missing controlled A/B OTA policy")
    check_dependencies(files, tmp / 'elf', tools, extra_paths)
    props = files['prop.default']
    require(b'ro.product.vendor.device=J706F\n' in props, 'device')
    require(b'ro.build.ab_update=true\n' in props, 'A/B configuration')
    require(b'sweet' not in props and b'sweet,sweetin' not in recovery, 'donor identifiers')
    if usb_otg:
        check_usb(files, health=beta >= 5)
    else:
        require(hashlib.sha256(files['init.recovery.qcom.rc']).hexdigest() ==
                '6010e65174aef1ccb13f906ff92e694b0009309e6e13b73e39dbf95c3e99bd0a',
                'Alpha 2-4 USB init')
    if dynamic:
        check_dynamic_partitions(files, usb_otg, media, beta >= 2, beta5 >= 1,
                                 writable_media=v1_1)
    else:
        require(hashlib.sha256(files['system/etc/recovery.fstab']).hexdigest() ==
                'a25cc17bd3fd45636a56314faddd878c8ebd88d7dcc4fe38cafc279e6e316fb9',
                'Alpha 2/3 microSD-only fstab')
    require('system/etc/twrp.flags' not in files, 'unexpected mount overrides')
    print('Verified J706F header, kernel, DTB, recovery DTBO, ARM64 binaries, properties and mounts.')
    print(digest(image), args.image.name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', choices=['alpha2', 'alpha3', 'alpha4', 'alpha5', 'alpha5-hal1', 'alpha5-media1', 'alpha5-media2', 'beta1-1', 'beta1-2', 'beta1-3', 'beta1-4', 'beta1-5', 'beta1-6', 'beta1-7', 'beta1-8', 'beta1-9', 'beta1-10', 'beta1-11', 'beta2-1', 'beta2-2', 'beta2-3', 'beta2-4', 'beta2-5', 'beta2-6', 'beta2-7', 'beta2-8', 'beta2-9', 'beta2-10', 'beta3-1', 'beta3-2', 'beta3-3', 'beta3-4', 'beta3-5', 'beta3-6', 'beta3-7', 'beta3-8', 'beta3-9', 'beta3-10', 'beta3-11', 'beta3-13', 'beta3-14', 'beta4-1', 'beta4-2', 'beta4-3', 'beta4-4', 'beta5-1', 'beta5-2', 'beta6-1', 'beta6-2', 'beta6-3', 'v1.0', 'v1.0.1', 'v1.0.2', 'v1.1.0'], default='v1.1.0')
    for option in ('stock', 'image', 'tools'):
        parser.add_argument('--' + option, type=Path, required=True)
    with tempfile.TemporaryDirectory() as directory:
        check(parser.parse_args(), Path(directory))
