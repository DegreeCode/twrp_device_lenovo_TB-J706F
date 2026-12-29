#!/usr/bin/env python3
"""Validate the source-built TB-J706F recovery without connecting a device."""
import argparse
from dataclasses import dataclass
import gzip
import hashlib
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

from build import GOODIX, ROOT, SIZE, STOCK, digest, entries, require, unpack_bootimg


HEALTH_IMPL = 'system/lib64/hw/android.hardware.health@2.0-impl-2.1.so'
HEALTH_SERVICE = 'android.hardware.health@2.1-service'
BOOT_HAL = 'system/bin/j706f-boot-hal'
LEGACY_BOOT_HAL = 'system/lib64/hw/android.hardware.boot@1.0-impl-j706f.so'


@dataclass(frozen=True)
class ReleaseFeatures:
    has_thermal: bool = False
    has_korean: bool = False
    has_v1_1_ota_and_media: bool = False
    has_guarded_activation: bool = False
    separate_maps: bool = False


RELEASES = {
    'v1.0': ReleaseFeatures(),
    'v1.0.1': ReleaseFeatures(has_thermal=True),
    'v1.0.2': ReleaseFeatures(has_thermal=True, has_korean=True),
    'v1.1.0': ReleaseFeatures(has_thermal=True, has_korean=True, has_v1_1_ota_and_media=True),
    'v1.1.1': ReleaseFeatures(has_thermal=True, has_korean=True, has_v1_1_ota_and_media=True),
    'v1.1.2': ReleaseFeatures(has_thermal=True, has_korean=True, has_v1_1_ota_and_media=True,
                              has_guarded_activation=True),
    'v1.1.3': ReleaseFeatures(has_thermal=True, has_korean=True, has_v1_1_ota_and_media=True,
                              has_guarded_activation=True),
    'v1.1.4': ReleaseFeatures(has_thermal=True, has_korean=True, has_v1_1_ota_and_media=True,
                              has_guarded_activation=True),
    'v1.1.5': ReleaseFeatures(has_thermal=True, has_korean=True, has_v1_1_ota_and_media=True,
                              has_guarded_activation=True),
    'v1.1.6': ReleaseFeatures(has_thermal=True, has_korean=True, has_v1_1_ota_and_media=True,
                              has_guarded_activation=True),
    'v1.1.7': ReleaseFeatures(has_thermal=True, has_korean=True, has_v1_1_ota_and_media=True,
                              has_guarded_activation=True, separate_maps=True),
}


def check_boot_control(files, scratch, path=BOOT_HAL):
    impl = files.get(path, b'')
    require(impl[:5] == b'\x7fELF\x02' and impl[18:20] == b'\xb7\0', 'Boot Control ARM64 implementation')
    require(b'ro.boot.slot_suffix' in impl and b'/dev/block/sde' in impl, 'J706F slot sources')
    require(b'/dev/block/by-name/misc' not in impl, 'unexpected misc boot control')
    scratch.write_bytes(impl)
    symbols = subprocess.check_output(['readelf', '--dyn-syms', '--demangle', '-W', scratch], text=True)
    rc_path = 'system/etc/init/android.hardware.boot@1.2-service.rc'
    rc = files[rc_path]
    if path == LEGACY_BOOT_HAL:
        require(re.search(r'FUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+HIDL_FETCH_IBootControl$', symbols, re.M),
                'missing Boot Control HAL factory')
        require(b'interface android.hardware.boot@1.0::IBootControl default' in rc, 'Boot HAL service')
        return
    require('LazyServiceRegistrar::registerService(' in symbols and
            'HIDL_FETCH_IBootControl' not in symbols and 'Passthrough' not in symbols,
            'expected direct lazy Boot HAL registration')
    expected = ['service boot-hal-1-2 /' + BOOT_HAL,
                *(f'interface android.hardware.boot@1.{v}::IBootControl default' for v in range(3)),
                'user root', 'group root', 'setenv LD_LIBRARY_PATH /system/lib64',
                'disabled', 'oneshot', 'seclabel u:r:recovery:s0']
    require([l.strip() for l in rc.decode().splitlines() if l.strip()] == expected,
            'unexpected Boot HAL startup or library path')
    for name, body in files.items():
        require(not re.fullmatch(r'android\.hardware\.boot@1\.\d+-(?:service(?:\.rc)?|impl.*\.so)',
                                 name.rsplit('/', 1)[-1]) or name == rc_path,
                'unexpected alternate Boot HAL ' + name)
        if name.endswith('.rc') and name != rc_path:
            require(not re.search(rb'(?m)^\s*interface\s+android\.hardware\.boot@', body),
                    'duplicate Boot HAL interface in ' + name)
    manifest = files.get('vendor/etc/vintf/manifest/android.hardware.boot@1.2.xml', b'')
    require(b'<transport>hwbinder</transport>' in manifest and
            b'<fqname>@1.2::IBootControl/default</fqname>' in manifest, 'missing Boot HAL transport')
    print('Verified direct J706F Boot HAL, lazy registration and recovery library path.')


def check_dependencies(files, scratch, tools=(), extra_paths=()):
    """Check the transitive DT_NEEDED names for core recovery executables."""
    pending = ['system/bin/' + n for n in ('init', 'adbd', 'recovery', 'linker64', *tools)]
    pending.extend(extra_paths)
    checked = set()

    def visit(path, system_only=False):
        if path in checked:
            return
        checked.add(path)
        data = files[path]
        require(data.startswith(b'\x7fELF'), 'expected ELF at ' + path)
        scratch.write_bytes(data)
        table = subprocess.check_output(['readelf', '-dW', scratch], text=True,
                                        env=dict(os.environ, LC_ALL='C'))
        dirs = ('system/lib64/',) if system_only else ('system/lib64/', 'vendor/lib64/', 'lib64/')
        for lib in re.findall(r'\(NEEDED\).*?\[(.*?)\]', table):
            require('/' not in lib, 'unexpected dependency path ' + lib)
            target = next((d + lib for d in dirs if d + lib in files), None)
            require(target, f'{path} requires missing {lib}')
            visit(target, system_only)

    # Visit the complete Boot HAL dependency tree before the broader search.
    if BOOT_HAL in pending:
        visit(BOOT_HAL, system_only=True)
    for path in pending:
        visit(path)
    print(f'Checked shared library dependencies for {len(checked)} ELF files.')


def check_theme_and_touch(files):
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


def check_android_map(text):
    """The A/B installer needs one unsuffixed misc mapping in fs_mgr format."""
    expected = {f'/{p}': (p, 'ext4', 'ro,noload', 'wait,logical,slotselect')
                for p in ('system', 'system_ext', 'product', 'vendor')}
    for p in ('boot', 'recovery', 'dtbo', 'vbmeta', 'vbmeta_system'):
        expected['/' + p] = ('/dev/block/by-name/' + p, 'emmc', 'ro', 'slotselect')
    expected['/misc'] = ('/dev/block/by-name/misc', 'emmc', 'ro', 'defaults')
    for line in text.splitlines():
        fields = line.split('#', 1)[0].split()
        if not fields:
            continue
        require(len(fields) == 5, 'expected five fs_mgr fields')
        source, mount, fs, options, flags = fields
        require(expected.pop(mount, None) == (source, fs, options, flags),
                'unexpected or duplicate fs_mgr entry')
    require(not expected, 'incomplete fs_mgr table')


def check_dynamic_partitions(files, writable_media, separate_maps=False):
    require(b'ro.boot.dynamic_partitions=true\n' in files['prop.default'], 'dynamic partitions')
    require(b'service lpdumpd /system/bin/lpdumpd' in files['system/etc/init/lpdumpd.rc'],
            'lpdump binder service')
    manager = files['system/etc/init/servicemanager.rc']
    require(b'start servicemanager' in manager and
            b'service servicemanager /system/bin/servicemanager' in manager,
            'automatic Binder service manager startup')
    fstab = files['system/etc/recovery.fstab']
    if separate_maps:
        check_android_map(fstab.decode())
        require(fstab == (ROOT / 'recovery/recovery.fstab').read_bytes(), 'Android recovery fstab')
        fstab = files.get('system/etc/twrp.fstab', b'')
    else:
        require('system/etc/twrp.fstab' not in files, 'unexpected TWRP map override')
    if writable_media:
        # This is also the single map shipped through v1.1.6.
        require(fstab == (ROOT / 'recovery/twrp.fstab').read_bytes(), 'TWRP partition map')
    require('system/bin/exfat-fuse' not in files, 'expected the kernel exFAT driver')
    check_partition_map(fstab.decode(), usb_otg=True, media=True, backups=True,
                        flash_os=True, writable_media=writable_media)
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


def check_usb(files, version):
    rc = files['init.recovery.qcom.rc']
    if version in ('v1.1.4', 'v1.1.5', 'v1.1.6', 'v1.1.7'):
        require(rc == (ROOT / 'recovery/root/init.recovery.qcom.rc').read_bytes(), 'device init')
    else:
        # Earlier releases removed f2 in the device rc, after the common init action.
        require(hashlib.sha256(rc).hexdigest() ==
                'dfd03cfe70e4b18e57787ebc6ac52e3a3621a0defd7ac7c0dd5839e222d1c32a',
                'legacy device init')
    require(b'libtwrpmtp-ffs.so' in files['system/bin/recovery'], 'MTP linkage')
    for entry in (b'functions/mtp.gs0', b'functions/ffs.adb', b'sys.usb.config=mtp,adb',
                  b'sys.usb.ffs.ready=1', b'idProduct 0x4EE2', b'configs/b.1/f2'):
        require(entry in rc, 'missing ' + entry.decode())
    for mode in ('adb', 'sideload', 'fastboot'):
        require(('sys.usb.config=' + mode).encode() in files['system/etc/init/hw/init.rc'],
                'missing USB mode ' + mode)
    print('Verified MTP with ADB, sideload, fastboot and the USB OTG mount policy.')


def check_mtp_reconnect(files):
    init = files['system/etc/init/hw/init.rc']
    require(b'rm /config/usb_gadget/g1/configs/b.1/f2\n'
            b'    rm /config/usb_gadget/g1/configs/b.1/f1\n'
            b'    setprop sys.usb.state none' in init, 'incomplete configfs teardown')
    mtp = files.get('system/lib64/libtwrpmtp-ffs.so', b'')
    for marker in (b'J706F: reporting internal MTP storage as read-only',
                   b'J706F: retrying MTP transport after start failure'):
        require(marker in mtp, 'missing MTP marker ' + marker.decode())
    require(b'J706F: USB transition to ' in files['system/bin/recovery'],
            'missing USB configuration handshake')


def check_ffs_reset(files):
    require(b'J706F: reusing FunctionFS after USB reset' in files['system/bin/adbd'],
            'missing J706F adbd patch')
    init = files['system/etc/init/hw/init.rc']
    setup, separator, bind = init.partition(
        b'on property:sys.usb.config=adb && property:sys.usb.ffs.ready=1 && property:sys.usb.configfs=1\n')
    require(separator and setup.endswith(
        b'    symlink /config/usb_gadget/g1/functions/ffs.adb /config/usb_gadget/g1/configs/b.1/f1\n'
        b'    start adbd\n\n') and
        b'on property:sys.usb.config=adb && property:sys.usb.configfs=1\n' in setup and
        bind.startswith(b'    write /config/usb_gadget/g1/UDC ${sys.usb.controller}\n'
                        b'    setprop sys.usb.state ${sys.usb.config}\n'),
        'unexpected ADB link setup or UDC bind order')


def check_vendor_pins(files, filename, expected_count=30):
    pins = (ROOT / 'recovery/root' / filename).read_bytes()
    require(files.get('system/etc/' + filename) == pins, 'missing or mismatched ' + filename)
    lines = pins.decode().splitlines()
    require(len(lines) == expected_count, f'expected {expected_count} pins in {filename}')
    seen = set()
    for number, line in enumerate(lines, 1):
        fields = line.split()
        require(len(fields) == 2 and re.fullmatch(r'[0-9a-f]{64}', fields[0]),
                f'invalid pin in {filename} line {number}')
        path = fields[1]
        require(path.startswith('/vendor/') and
                all(part not in ('', '.', '..') for part in path.split('/')[2:]),
                f'invalid vendor path in {filename} line {number}')
        require(path not in seen, 'duplicate vendor pin ' + path)
        seen.add(path)
        require(path[1:] not in files and path not in files,
                'vendor file embedded in ramdisk ' + path)


def check_recovery_policy(files):
    recovery = files['system/bin/recovery']
    require(b'J706F: restore destination denied' in recovery and
            b'J706F: RAM target denied' in recovery, 'missing restore write policy')
    require(b'J706F: incompatible boot backup' in recovery and
            b'J706F: boot backup identity unavailable' in recovery, 'missing backup identity')
    require(b'J706F: image operation denied' in recovery and
            b'J706F: staged boot image in RAM only' in recovery, 'missing image gate')
    require(b'J706F: OTA envelope verified' in recovery and
            b'J706F: ZIP installation blocked by read-only policy' in recovery,
            'missing read-only OTA gate')
    require(b'J706F: OTA requires installed device state' in recovery, 'OTA compatibility policy')
    require(b'J706F: protected 33 ROW partitions including factory state' in recovery,
            'missing ROW factory partition guard')
    require(b'J706F: ignoring protected data entry' in recovery, 'missing data isolation')
    require(b'J706F: preserving block read-only flags' in recovery, 'block protection')
    require(b'J706F: internal block devices protected' in recovery, 'missing internal write guard')
    require(b'J706F: internal block devices protected including persist' in recovery,
            'missing persist protection')
    for marker in (b'J706F: raw backup incomplete', b'J706F: raw sync failed',
                   b'J706F: refusing interrupted backup set',
                   b'J706F: raw restore interrupted'):
        require(marker in recovery, 'missing raw I/O check ' + marker.decode())
    require('io-fault' not in files and 'io-test.sh' not in files, 'guest fault test in recovery')
    require(b'J706F: requiring SHA-256 backup digests' in recovery, 'missing backup policy')
    require(b'J706F: raw restore size mismatch' in recovery and
            b'J706F: missing or invalid raw restore digest' in recovery, 'missing restore policy')
    require(b'J706F: sideload install result=' in recovery, 'missing sideload handler')
    daemon = files['system/bin/minadbd']
    require(b'DONEDONE' in daemon and b'/tmp/lab.trace' not in daemon, 'unexpected test peer')

    require(b'J706F: adding read-only Internal Storage to MTP' in recovery and
            b'J706F: read-only /data unlocked on startup' in recovery,
            "missing GUI read-only FBE and MTP integration")
    require(b'J706F: flashed verified image to ' in recovery and
            b'J706F: restored verified raw partition ' in recovery,
            "missing verified image write policy")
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

    require(b'wipe_policy=ok' in files['system/bin/j706f-wipe'],
            'missing wipe policy tool marker')
    require(b'J706F: wipe blocked on protected partition' in recovery and
            b'J706F: wipe path blocked by protection policy' in recovery and
            b'J706F: controlled factory reset' in recovery and
            b'J706F: controlled format data' in recovery,
            'missing controlled wipe/format policy')


def check_slot_guards(files, boot_hal=BOOT_HAL):
    hal = files[boot_hal]
    for token in (b'ro.boot.j706f_lab', b'/tmp/j706f-gpt.new', b'liblp.so',
                  b'J706F recovery boot control is read-only'):
        require(token in hal, 'missing slot guard ' + token.decode())
    for path in ('slot-client', 'slot-test.sh', 'gpt-initial', 'mock-lun'):
        require(path not in files, 'guest fixture in recovery ' + path)
    require('ui-target' not in files and b'property.lab.slot.' not in files['twres/landscape.xml'],
            'guest slot UI probe in recovery')
    require(b'J706F: target slot not populated' in hal and
            b'J706F: switched active slot to ' in hal,
            'missing controlled Qualcomm slot switch')


def check_clock(files):
    recovery = files['system/bin/recovery']
    require(b'J706F: recovery clock from' in recovery and b'JST-9;JSTDT' in recovery,
            'missing recovery clock fix')
    calibration = ROOT / 'prebuilt/j706f-rtc'
    if calibration.is_file() and 'j706f-rtc' in files:
        raw = calibration.read_bytes()
        require(re.fullmatch(rb'[0-9]{1,10} [0-9]{10}\n', raw) and files.get('j706f-rtc') == raw,
                'invalid or mismatched RTC calibration')
    else:
        require('j706f-rtc' not in files, 'unexpected device calibration')


def check_data_mount(files, version):
    script = files['system/etc/j706f-data.sh']
    if version not in ('v1.1.6', 'v1.1.7'):
        # Earlier images embedded the previous mount helper.
        expected = {
            'v1.0': '6593ccd3f0c937fd7bfe40700768b33231dc06aeba0bf5571b29d49784c6485f',
            'v1.0.1': '98a3a4aa9cbbc2697d6ba1792dbf8804b9ab6c6783274d87c7b90f16ddd7df5a',
            'v1.0.2': '2dd6e696c0ae5857a70907d1f64ad941661ab14c19ec9b45e3000bf7b716c24d',
            'v1.1.0': '2dd6e696c0ae5857a70907d1f64ad941661ab14c19ec9b45e3000bf7b716c24d',
        }.get(version, '93ce3c99ff176266206ab2f8cbe62273ecd16b0d27b463b2004b90e19465040c')
        require(hashlib.sha256(script).hexdigest() == expected, 'unexpected legacy data helper')
        return
    require(script == (ROOT / 'recovery/root/j706f-data.sh').read_bytes() and
            files.get('j706f-data.sh', script) == script, 'unexpected read-only data helper')
    profile = files['system/bin/j706f-profile']
    for marker in (b'--check-f2fs', b'J706F: cannot verify a clean read-only F2FS checkpoint',
                   b'ro,inlinecrypt,nodiscard,background_gc=off', b'ro,nodiscard,background_gc=off'):
        require(marker in profile, 'missing F2FS guard ' + marker.decode())
    require(b'disable_roll_forward' not in profile and b'norecovery' not in profile,
            'unsafe F2FS recovery options in profile')


def check_relock(files):
    for path, marker in (
        ('system/bin/recovery', b'J706F_MTP_STOPPED'),
        ('system/bin/recovery', b'J706F: MTP child shutdown unconfirmed'),
        ('system/lib64/libtwrpmtp-ffs.so', b'J706F: internal MTP storage without inode watches'),
        ('system/bin/j706f-decrypt', b'J706F: fscrypt key absent'),
        ('system/bin/j706f-decrypt', b'J706F: fscrypt status failed'),
        ('system/bin/j706f-fbe', b'J706F: vendor umount attempt='),
        ('system/bin/j706f-fbe', b'J706F: vendor candidate pid='),
        ('system/bin/j706f-fbe', b'J706F: vendor scan mounts='),
    ):
        require(marker in files.get(path, b''), 'missing relock check in ' + path)
    require(files.get('system/bin/twrp'), 'missing MTP shutdown client')


def check_security_stack(files, version):
    check_vendor_pins(files, 'j706f-row.sha256')
    require(b'libfscrypttwrp.so' in files['system/bin/j706f-fbe'],
            'missing fscrypt parser dependency')
    for dep in (b'libbinder_ndk.so', b'libhidlbase.so', b'AServiceManager_checkService'):
        require(dep in files['system/bin/j706f-fbe'], 'missing passive HAL discovery')

    security = files["system/etc/j706f-security.sh"]
    if version in ('v1.1.6', 'v1.1.7'):
        require(security == (ROOT / "recovery/root/j706f-security.sh").read_bytes() and
                files.get("j706f-security.sh", security) == security, "unexpected service gate")
        check_relock(files)
    else:
        require(hashlib.sha256(security).hexdigest() ==
                '31af34966ba70c08ca0655c15dd3c8ca8ac6280bc052d07cae1b2495c25d912e',
                'unexpected legacy service gate')
    for name in ("qsee", "keymaster", "gatekeeper"):
        require(re.search(r"^service j706f-" + name + r" /vendor/bin/hw/[^\n]+\n    disabled\n    oneshot",
                          files["init.recovery.qcom.rc"].decode(), re.M), "automatic vendor service")
    require(b'hardware_auth_services=' in files["system/bin/j706f-fbe"], "missing HAL health check")
    require("system/bin/j706f-lab-gatekeeper" not in files, "unexpected lab binary")
    require(b'J706F: export unavailable' in files["system/bin/j706f-stage"], "missing export gate")
    require(files["system/etc/j706f-qseecomd.sh"] ==
            (ROOT / "recovery/root/j706f-qseecomd.sh").read_bytes(), "missing qseecomd wrapper")
    require(re.search(r"^service j706f-qseecomd /system/bin/sh /system/etc/j706f-qseecomd\.sh\n    disabled\n    oneshot",
                      files["init.recovery.qcom.rc"].decode(), re.M), "automatic qseecomd service")
    require(b'J706F: /data read-only safety check failed' in files["system/bin/j706f-decrypt"],
            "missing decrypt safety gate")
    props = files["prop.default"]
    require(b'ro.build.version.release=11\n' in props and
            b'ro.build.version.security_patch=2023-08-05\n' in props and
            b'ro.vendor.build.security_patch=2023-08-05\n' in props,
            "missing ROW Keymaster OS/patchlevel props")
    check_data_mount(files, version)
    require(b'gatekeeper rejected credential' in files["system/bin/j706f-decrypt"],
            "missing synthetic password credential path")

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


def check_ramdisk(files, version, scratch):
    features = RELEASES[version]
    for name in ('init', 'adbd', 'recovery'):
        elf = files['system/bin/' + name]
        require(elf[:5] == b'\x7fELF\x02' and elf[18:20] == b'\xb7\0', name)
    require(files['init'] == b'/system/bin/init', 'init symlink')
    for path in ('twres/ui.xml', 'init.recovery.service.rc'):
        require(files[path], path)
    recovery = files['system/bin/recovery']
    require(('3.7.1_12-J706F-' + version).encode() in recovery, 'TWRP build identifier')
    check_theme_and_touch(files)
    check_recovery_policy(files)
    boot_hal = BOOT_HAL if version in ('v1.1.6', 'v1.1.7') else LEGACY_BOOT_HAL
    check_boot_control(files, scratch, boot_hal)
    check_slot_guards(files, boot_hal)
    check_clock(files)
    check_health(files)
    check_security_stack(files, version)
    check_usb(files, version)
    if version in ('v1.1.4', 'v1.1.5', 'v1.1.6', 'v1.1.7'):
        check_mtp_reconnect(files)
    if version in ('v1.1.5', 'v1.1.6', 'v1.1.7'):
        check_ffs_reset(files)
    check_dynamic_partitions(files, writable_media=features.has_v1_1_ota_and_media,
                             separate_maps=features.separate_maps)
    require('system/etc/twrp.flags' not in files, 'unexpected mount overrides')
    props = files['prop.default']
    require(b'ro.product.vendor.device=J706F\n' in props, 'device')
    require(b'ro.build.ab_update=true\n' in props, 'A/B configuration')
    require(b'sweet' not in props and b'sweet,sweetin' not in recovery, 'donor identifiers')

    tools = ('lpdump', 'lpdumpd', 'servicemanager', 'fastbootd', 'mount.ntfs',
             HEALTH_SERVICE, 'hwservicemanager',
             'j706f-fbe', 'j706f-stage', 'j706f-decrypt', 'j706f-bootctl',
             'j706f-profile', 'j706f-wipe')
    if boot_hal == LEGACY_BOOT_HAL:
        tools += ('android.hardware.boot@1.2-service',)
    extra_paths = (boot_hal, HEALTH_IMPL) + tuple('system/lib64/' + name + '.so' for name in (
        'android.hardware.gatekeeper@1.0', 'android.hardware.keymaster@4.0',
        'android.hardware.keymaster@4.1', 'android.hidl.allocator@1.0',
        'android.hidl.memory@1.0', 'libhidlmemory', 'libion', 'libxml2', 'libsqlite'))

    if features.has_thermal:
        require(b'J706F: CPU thermal sensor ready' in recovery,
                'missing J706F CPU thermal sensor')
    if features.has_korean:
        require(files.get('twres/languages/ko.xml') ==
                (ROOT / 'recovery/root/twres/languages/ko.xml').read_bytes(),
                'missing or mismatched Korean language pack')
        require(bool(files.get('twres/fonts/DroidSansFallback.ttf')),
                'missing CJK/Hangul fallback font for Korean language pack')
    if features.has_v1_1_ota_and_media:
        tools += ('update_engine_sideload',)
        check_vendor_pins(files, 'j706f-zui14.sha256')
        rc_text = files["init.recovery.qcom.rc"].decode()
        require(re.search(
            r"^service j706f-keymaster-41 /vendor/bin/hw/android\.hardware\.keymaster@4\.1-service-qti\n"
            r"    disabled\n    oneshot\n    user system\n    group system drmrpc\n"
            r"    setenv LD_LIBRARY_PATH /system/lib64:/vendor/lib64:/vendor/lib64/hw\n"
            r"    seclabel u:r:recovery:s0",
            rc_text, re.M), "missing Keymaster 4.1 service")
        require(b"J706F: controlled A/B payload.bin OTA allowed" in recovery,
                "missing controlled A/B OTA policy")
    if features.has_guarded_activation:
        check_ota_activation(files, boot_hal)
    if version in ('v1.1.3', 'v1.1.4', 'v1.1.5', 'v1.1.6', 'v1.1.7'):
        for marker in (b'J706F: unverified S630601 firmware or retained AVB chain',
                       b'J706F: retained OTA partitions changed or unlocked'):
            require(marker in recovery, 'missing stock-dependent OTA guard')
        for marker in (b'J706F: refusing physical partition unlock',
                       b'J706F: OTA envelope changed before installation',
                       b'J706F: refusing mismatched OTA manifest before writes',
                       b'J706F: verified partitions do not match OTA plan'):
            require(marker in files['system/bin/update_engine_sideload'],
                    'missing sideload plan verification')
        # Short XML keys such as fqname can be inlined as ARM instructions.
        # Check the HIDL interface names and instance suffix in the profile ELF.
        for marker in (b'IKeymasterDevice', b'IGatekeeper', b'/default', b'interface'):
            require(marker in files['system/bin/j706f-profile'],
                    'missing VINTF profile marker ' + marker.decode())
    check_dependencies(files, scratch, tools, extra_paths)


def check_ota_activation(files, boot_hal=BOOT_HAL):
    for path, marker in (
            (boot_hal, b'J706F: OTA mark rejected'),
            (boot_hal, b'J706F: OTA already running or lock unavailable'),
            ('system/bin/recovery', b'J706F: verified OTA activation failed'),
            ('system/bin/update_engine_sideload', b'J706F: refusing download without unbootable target'),
            ('system/bin/update_engine_sideload', b'J706F: deferring activation to recovery')):
        require(marker in files.get(path, b''), 'missing OTA guard in ' + path)


def check(args, tmp):
    require(digest(args.stock) == STOCK, 'unexpected stock recovery')
    require(args.image.stat().st_size == SIZE, 'recovery partition size')
    # avbtool resolves the hash descriptor against recovery.img in this directory.
    image = tmp / 'recovery.img'
    shutil.copyfile(args.image, image)
    print(subprocess.check_output([sys.executable, '-B', args.tools / 'avbtool.py',
                                   'verify_image', '--image', image], text=True))
    original = unpack_bootimg(args.tools, args.stock, tmp / 'stock')
    built = unpack_bootimg(args.tools, image, tmp / 'source')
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
    check_ramdisk(files, args.version, tmp / 'elf')
    print('Verified J706F header, kernel, DTB, recovery DTBO, ARM64 binaries, properties and mounts.')
    print(digest(image), args.image.name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', choices=RELEASES, default='v1.1.7')
    for option in ('stock', 'image', 'tools'):
        parser.add_argument('--' + option, type=Path, required=True)
    with tempfile.TemporaryDirectory() as directory:
        check(parser.parse_args(), Path(directory))
