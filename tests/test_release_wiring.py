"""Release configuration, verifier behavior and recovery integration tests."""

import argparse
import os
from pathlib import Path
import py_compile
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import xml.etree.ElementTree as ET

from test_helpers import PATCH, ROOT, compile_cpp, make_elf, patch_live_text

with mock.patch.object(sys, "path", [str(ROOT), *sys.path]):
    import verify_source

RECOVERY = ROOT / "recovery/root"
ETC = ROOT / "recovery/etc"
VIRT = ROOT / "tests/virt"
UPSTREAM = (ROOT.parents[2] / "bootable/recovery"
            if ROOT.parts[-3:] == ("device", "lenovo", "J706F") else None)
BCB_STARTUP = "J706F: skipping startup BCB write to keep /misc read-only"
BCB_CLEAR = "J706F: keeping /misc read-only; skipping BCB clear"


def xml_strings(xml):
    return {s.attrib["name"]: s.text or "" for s in xml.findall("./resources/string")}


def placeholders(value):
    return re.findall(r"\{\d+\}|%tw_\w+%|%llu|%i%%", value)


class ReleaseWiringTest(unittest.TestCase):
    def test_build_configuration(self):
        board = (ROOT / "BoardConfig.mk").read_text()
        self.assertRegex(board, r"(?m)^TW_DEVICE_VERSION\s*:=\s*J706F-v1\.1\.8$")
        self.assertRegex(board, r"(?m)^TW_EXTRA_LANGUAGES\s*:=\s*true$")

        product = (ROOT / "twrp_J706F.mk").read_text().replace("\\\n", " ")

        def product_items(name):
            values = re.findall(rf"^{name}\s*[+:]?=(.*)$", product, re.M)
            return {item for value in values for item in value.split("#")[0].split()}

        tools = {
            "j706f-boot-hal": "BootControl.cpp",
            "j706f-bootctl": "BootCtlTool.cpp", "j706f-profile": "ProfileTool.cpp",
            "j706f-wipe": "WipeTool.cpp", "j706f-fbe": "FbeStatus.cpp",
            "j706f-decrypt": "DecryptData.cpp",
        }
        self.assertLessEqual(set(tools) | {"update_engine_sideload"}, product_items("PRODUCT_PACKAGES"))
        self.assertNotIn("j706f-stage", product_items("PRODUCT_PACKAGES"))
        self.assertNotIn("j706f-profiles.conf", product)
        for name in ("j706f-row.sha256", "j706f-zui14.sha256", "j706f-security.sh",
                     "j706f-data.sh", "j706f-qseecomd.sh"):
            self.assertIn(f"device/lenovo/J706F/recovery/etc/{name}:recovery/root/system/etc/{name}",
                          product_items("PRODUCT_COPY_FILES"))
            self.assertFalse((RECOVERY / name).exists())
        self.assertFalse((RECOVERY / "j706f-profiles.conf").exists())

        modules = {}
        for block in (ROOT / "bootctrl/Android.mk").read_text().split("include $(CLEAR_VARS)"):
            if "include $(BUILD_EXECUTABLE)" in block:
                fields = dict(re.findall(r"^(LOCAL_\w+)\s*:=\s*(.+)$", block, re.M))
                modules[fields["LOCAL_MODULE"]] = fields
        self.assertEqual(modules["j706f-stage"]["LOCAL_MODULE_TAGS"], "tests")
        self.assertNotIn("TARGET_RECOVERY_ROOT_OUT", modules["j706f-stage"].get("LOCAL_MODULE_PATH", ""))
        for name, source in tools.items():
            with self.subTest(tool=name):
                module = modules[name]
                self.assertIn(source, module["LOCAL_SRC_FILES"].split())
                self.assertEqual(module["LOCAL_MODULE_PATH"], "$(TARGET_RECOVERY_ROOT_OUT)/system/bin")
                self.assertLessEqual({"-Wall", "-Wextra", "-Werror", "-std=c++17"},
                                     set(module["LOCAL_CPPFLAGS"].split()))

    def test_boot_hal_service_and_alternate_rejection(self):
        name = 'system/etc/init/android.hardware.boot@1.2-service.rc'
        manifest = 'vendor/etc/vintf/manifest/android.hardware.boot@1.2.xml'
        rc = patch_live_text('+service boot-hal-1-2 ', 'diff --git a/etc/init.rc').encode()
        elf = (b'\x7fELF\x02' + bytes(13) + b'\xb7\0ro.boot.slot_suffix\0/dev/block/sde')
        files = {verify_source.BOOT_HAL: elf, name: rc,
                 manifest: b'<transport>hwbinder</transport><fqname>@1.2::IBootControl/default</fqname>'}
        symbols = 'UND android::hardware::LazyServiceRegistrar::registerService(...)'
        with mock.patch.object(subprocess, 'check_output', return_value=symbols) as readelf:
            verify_source.check_boot_control(files, mock.Mock())
            for change in (
                    {name: rc.replace(b'oneshot', b'')},
                    {name: rc.replace(b'disabled', b'')},
                    {name: rc.replace(b'/system/lib64', b'/vendor/lib64:/system/lib64')},
                    {name: rc.replace(b'@1.1', b'@1.2')},
                    {manifest: b''},
                    {'system/bin/android.hardware.boot@1.2-service': elf},
                    {'system/etc/init/duplicate.rc': rc},
                    {'system/lib64/hw/android.hardware.boot@1.0-impl-j706f.so': elf}):
                with self.subTest(path=next(iter(change))), self.assertRaises(ValueError):
                    verify_source.check_boot_control({**files, **change}, mock.Mock())
            readelf.return_value = 'FUNC GLOBAL DEFAULT 7 HIDL_FETCH_IBootControl'
            with self.assertRaises(ValueError):
                verify_source.check_boot_control(files, mock.Mock())

    def test_boot_hal_transitive_libraries_must_be_in_recovery_system(self):
        files = {'system/bin/' + n: b'\x7fELF' for n in ('init', 'adbd', 'recovery', 'linker64')}
        files.update({verify_source.BOOT_HAL: b'\x7fELFservice',
                      'system/lib64/libfirst.so': b'\x7fELFfirst',
                      'vendor/lib64/libsecond.so': b'\x7fELFsecond'})
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Path(tmp) / 'elf'

            def readelf(*args, **kwargs):
                return {b'\x7fELFservice': '(NEEDED) [libfirst.so]',
                        b'\x7fELFfirst': '(NEEDED) [libsecond.so]'}.get(scratch.read_bytes(), '')

            with mock.patch.object(subprocess, 'check_output', side_effect=readelf):
                roots = (verify_source.BOOT_HAL, 'system/lib64/libfirst.so')
                with self.assertRaisesRegex(ValueError, 'missing libsecond.so'):
                    verify_source.check_dependencies(files, scratch, extra_paths=roots)
                files['system/lib64/libsecond.so'] = b'\x7fELFsecond'
                verify_source.check_dependencies(files, scratch, extra_paths=roots)

    def test_verifier_cli(self):
        # Capture the configured CLI before it starts reading recovery images.
        with mock.patch.object(argparse.ArgumentParser, "parse_args", autospec=True,
                               side_effect=StopIteration) as parse:
            with self.assertRaises(StopIteration):
                runpy.run_path(str(ROOT / "verify_source.py"), run_name="__main__")
        parser = parse.call_args.args[0]
        required = ["--stock", "stock", "--image", "image", "--tools", "tools"]
        self.assertEqual(parser.parse_args(required).version, "v1.1.8")
        self.assertFalse(parser.parse_args(required).allow_local_rtc)
        args = parser.parse_args([*required, "--version", "v1.1.8", "--allow-local-rtc"])
        self.assertTrue(args.allow_local_rtc)
        with mock.patch.object(parser, "error", side_effect=ValueError), self.assertRaises(ValueError):
            parser.parse_args([*required, "--version", "v1.1.7"])

    def test_release_ramdisk(self):
        elf = make_elf()
        identifier = b"3.7.1_12-J706F-v1.1.8"
        build = elf + identifier
        files = {"init": b"/system/bin/init", "system/bin/init": elf, "system/bin/adbd": elf,
                 "system/bin/recovery": build, "twres/ui.xml": b"ui", "init.recovery.service.rc": b"rc",
                 "prop.default": b"ro.build.user=builder\nro.build.host=j706f\n"}

        def verify(**changes):
            verify_source.check_ramdisk({**files, **changes}, "v1.1.8", mock.Mock())

        for prefix in (b"1", b"a", b".", b"-", b"_"):
            with self.subTest(prefix=prefix), self.assertRaisesRegex(ValueError, "build identifier"):
                verify(**{"system/bin/recovery": elf + prefix + identifier})
        for suffix in (b"0", b"a", b".1", b"-rc1", b"_test"):
            with self.subTest(suffix=suffix), self.assertRaisesRegex(ValueError, "build identifier"):
                verify(**{"system/bin/recovery": build + suffix})
        # Stop at the next independent check after a valid build ID.
        with mock.patch.object(verify_source, "check_theme_and_touch", side_effect=StopIteration):
            for suffix in (b"", b"\0", b" "):
                with self.assertRaises(StopIteration):
                    verify(**{"system/bin/recovery": build + suffix})
        for path in ("j706f-data.sh", "j706f-security.sh", "j706f-qseecomd.sh",
                     "j706f-row.sha256", "j706f-zui14.sha256", "j706f-profiles.conf",
                     "system/etc/j706f-profiles.conf", "system/bin/j706f-stage"):
            source = ETC / path
            body = source.read_bytes() if source.is_file() else b""
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "unexpected ramdisk entry"):
                copies = {"system/etc/" + path: body} if source.is_file() else {}
                verify(**{path: body, **copies})
        for prop in (b"ro.build.user=alice", b"ro.build.host=workstation", b"path=/home/test",
                     b"path=/Users/test", b"ro.boot.serialno=test", b"ro.serialno=TEST",
                     b"ro.boot.serialno = TEST", b" \tro.serialno\t= TEST"):
            with self.subTest(prop=prop), self.assertRaisesRegex(ValueError, "non-generic|private"):
                verify(**{"prop.default": files["prop.default"] + prop + b"\n"})

    def test_local_rtc_requires_opt_in_and_exact_match(self):
        data = b"12345 1700000000\n"
        files = {"prop.default": b"ro.build.user=root\nro.build.host=j706f.local\n", "j706f-rtc": data}
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(verify_source, "ROOT", Path(tmp)):
            path = Path(tmp) / "prebuilt/j706f-rtc"
            path.parent.mkdir()
            for content in (None, b"12346 1700000000\n", data):
                if content:
                    path.write_bytes(content)
                with self.assertRaisesRegex(ValueError, "calibration"):
                    verify_source.check_ramdisk(files, "v1.1.8", mock.Mock())
                if content != data:
                    with self.assertRaisesRegex(ValueError, "calibration"):
                        verify_source.check_public_hygiene(files, allow_local_rtc=True)
            verify_source.check_public_hygiene(files, allow_local_rtc=True)
            path.write_bytes(b"invalid\n")
            with self.assertRaisesRegex(ValueError, "calibration"):
                verify_source.check_public_hygiene({**files, "j706f-rtc": path.read_bytes()}, True)

    def test_recovery_requires_both_bcb_markers(self):
        added = "\n".join(line[1:] for line in PATCH.splitlines() if line.startswith("+")).encode()
        startup = BCB_STARTUP.encode()
        clear = BCB_CLEAR.encode()
        library, recovery = "system/lib64/libaosprecovery.so", "system/bin/recovery"
        files = {library: patch_live_text("diff --git a/install/get_args.cpp ", "diff --git a/mtp/").encode(),
                 recovery: added.replace(startup, b""), "system/bin/minadbd": b"DONEDONE",
                 "system/bin/j706f-wipe": b"wipe_policy=ok"}
        verify_source.check_recovery_policy(files)
        for path, other, marker in ((library, recovery, startup), (recovery, library, clear)):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "BCB"):
                verify_source.check_recovery_policy(
                    {**files, path: files[path].replace(marker, b""), other: files[other] + marker})

    def test_startup_keeps_misc_read_only(self):
        main = patch_live_text("diff --git a/twrp.cpp ", "diff --git a/twrpinstall/")
        before = main[:main.index("startup.parse(")]
        self.assertRegex(before, r"if \(!PartitionManager\.Protect_J706F_Partitions\(\)\)\s*\{[^}]*return -1;")
        guard = patch_live_text("+static bool ProtectJ706FPartitions()", "int TWPartitionManager::Process_Fstab")
        self.assertIn('== 33, "ROW guard coverage"', guard)
        self.assertIn('"misc"', guard)
        self.assertIn("ioctl(fd, BLKROSET, &lock)", guard)
        self.assertIn("ioctl(fd, BLKROGET, &state)", guard)
        self.assertIn("return ProtectJ706FPartitions();", guard)

        # The standalone tree has a unified diff. Restrict its only edit in
        # get_args to replacing the writeback block. The upstream read, argv
        # parsing and boot-fastboot/boot-rescue branches lie outside the hunk.
        diff = PATCH.split("diff --git a/install/get_args.cpp ", 1)[1].split("diff --git ", 1)[0]
        self.assertEqual(PATCH.count("diff --git a/install/get_args.cpp "), 1)
        self.assertEqual(diff.count("@@ -"), 1)
        hunk = diff.split("@@ -", 1)[1].splitlines()[1:]
        removed = [line[1:].strip() for line in hunk if line.startswith("-")]
        added = [line[1:].strip() for line in hunk if line.startswith("+")]
        self.assertEqual([line for line in removed if not line.startswith("//")], [
            "std::vector<std::string> options(args.cbegin() + 1, args.cend());",
            "if (!update_bootloader_message(options, &err)) {",
            'LOG(ERROR) << "Failed to set BCB message: " << err;', "}"])
        self.assertEqual(added, [f'LOG(INFO) << "{BCB_STARTUP}";'])

        clear = patch_live_text("void TWFunc::Clear_Bootloader_Message() {", "void TWFunc::Update_Intent_File")
        self.assertNotIn("clear_bootloader_message(", clear)
        self.assertIn(BCB_CLEAR, clear)

    @unittest.skipUnless(UPSTREAM, "requires a synced TWRP tree at device/lenovo/J706F")
    def test_applied_get_args_patch(self):
        source = (UPSTREAM / "install/get_args.cpp").read_text()
        for token in ("read_bootloader_message(", "boot-fastboot", "boot-rescue", ".recovery"):
            self.assertIn(token, source)
        self.assertRegex(source, r"args\b[^;]*\*argv")
        self.assertNotIn("update_bootloader_message(", source)

    def test_ota_partition_map(self):
        text = (ROOT / "recovery/recovery.fstab").read_text()
        verify_source.check_android_map(text)
        misc = "/dev/block/by-name/misc /misc emmc ro defaults"
        rows = [" ".join(line.split()) for line in text.splitlines() if not line.startswith("#")]
        self.assertEqual(rows.count(misc), 1)
        for bad in ("", misc + "\n" + misc, misc.replace("ro ", "rw "),
                    misc.replace("defaults", "slotselect"), misc.replace("misc ", "misc_a ", 1),
                    misc.replace("defaults", "backup=1"), misc.replace("defaults", "flashimg=1"),
                    "/misc emmc /dev/block/by-name/misc flags=backup=0",
                    misc + "\n/dev/block/by-name/userdata /data f2fs rw wait"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                verify_source.check_android_map("\n".join(bad if row == misc else row for row in rows))
        self.assertIn("recovery/twrp.fstab:recovery/root/system/etc/twrp.fstab",
                      (ROOT / "twrp_J706F.mk").read_text())

    def test_removable_partition_map(self):
        fstab = (ROOT / "recovery/twrp.fstab").read_text()
        verify_source.check_partition_map(fstab)
        with self.assertRaises(ValueError):
            verify_source.check_partition_map(fstab.replace("rw,nosuid,nodev", "ro,nosuid,nodev"))
        base_files = {
            "prop.default": b"ro.boot.dynamic_partitions=true\n",
            "system/etc/init/lpdumpd.rc": b"service lpdumpd /system/bin/lpdumpd\n",
            "system/etc/init/servicemanager.rc":
                b"start servicemanager\nservice servicemanager /system/bin/servicemanager\n",
        }
        split = {**base_files,
                 "system/etc/recovery.fstab": (ROOT / "recovery/recovery.fstab").read_bytes(),
                 "system/etc/twrp.fstab": fstab.encode()}
        verify_source.check_dynamic_partitions(split)
        for path in ("system/etc/twrp.fstab", "system/etc/recovery.fstab"):
            for bad in (b"", split[path] + b"# changed\n"):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    verify_source.check_dynamic_partitions({**split, path: bad})
        with self.assertRaises(ValueError):
            verify_source.check_dynamic_partitions({**base_files, "system/etc/recovery.fstab": fstab.encode()})

    def test_shipped_vendor_pins(self):
        for name in ("j706f-row.sha256", "j706f-zui14.sha256"):
            with self.subTest(name=name):
                pins = (ETC / name).read_bytes()
                lines = pins.decode().splitlines()
                self.assertEqual(len(lines), 30)
                for line in lines:
                    self.assertRegex(line, r"^[0-9a-f]{64}\s+/vendor/\S+$")
                self.assertEqual(len({line.split()[1] for line in lines}), 30)
                verify_source.check_vendor_pins({f"system/etc/{name}": pins}, name)

    def test_vendor_pin_validation(self):
        name = "pins.sha256"
        lines = [f"{i:064x}  /vendor/lib64/test{i}.so" for i in range(30)]
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(verify_source, "ROOT", Path(tmp)):
            path = Path(tmp) / "recovery/etc" / name
            path.parent.mkdir(parents=True)

            def check(entries, embedded=None):
                # Match the source and ramdisk copies even for malformed inputs.
                pins = ("\n".join(entries) + "\n").encode()
                path.write_bytes(pins)
                files = {f"system/etc/{name}": pins}
                if embedded:
                    files[embedded] = b"embedded"
                verify_source.check_vendor_pins(files, name)

            check(lines)
            invalid = {
                "count": lines[:-1],
                "non-hex": ["g" + lines[0][1:], *lines[1:]],
                "prefix": [lines[0].replace("/vendor/", "/system/"), *lines[1:]],
                "duplicate": [lines[0].replace("test0", "test1"), *lines[1:]],
            }
            for reason, entries in invalid.items():
                with self.subTest(reason=reason), self.assertRaises(ValueError):
                    check(entries)
            for embedded in ("vendor/lib64/test0.so", "/vendor/lib64/test0.so"):
                with self.subTest(embedded=embedded), self.assertRaises(ValueError):
                    check(lines, embedded)

    def test_security_profiles_and_keymaster41(self):
        rc = (RECOVERY / "init.recovery.qcom.rc").read_text()
        service = re.search(r"^service j706f-keymaster-41\s+"
                            r"/vendor/bin/hw/android\.hardware\.keymaster@4\.1-service-qti\n"
                            r"((?:[ \t]+.*\n)+)", rc, re.M)
        self.assertIsNotNone(service)
        directives = {line.strip() for line in service[1].splitlines()}
        self.assertLessEqual({
            "disabled", "oneshot", "user system", "group system drmrpc",
            "setenv LD_LIBRARY_PATH /system/lib64:/vendor/lib64:/vendor/lib64/hw",
            "seclabel u:r:recovery:s0",
        }, directives)

        security = (ETC / "j706f-security.sh").read_text()
        self.assertIn("j706f-profile --env /vendor", security)
        self.assertIn('sha256sum -c "$PIN_FILE"', security)
        self.assertIn("HAL_KEYMASTER", security)
        self.assertIn("hidl_4_1", security)
        self.assertIn("km_svc=j706f-keymaster-41", security)
        self.assertIn("hidl android.hardware.keymaster@4.1::IKeymasterDevice/default registered",
                      security)
        self.assertIn('"$km_svc"', security)
        self.assertIn('"$km_reg"', security)

        self.assertIn("strict_sha256)", security)
        self.assertIn("dynamic_elf_verified)", security)
        self.assertNotIn("j706f-profiles.conf", security)
        self.assertFalse((ETC / "j706f-profiles.conf").exists())

    def test_korean_language_pack(self):
        ko = ET.parse(RECOVERY / "twres/languages/ko.xml")
        self.assertEqual(ko.findtext("display"), "Korean")
        fonts = {r.get("name"): r.get("filename")
                 for r in ko.findall("./resources/resource[@type='fontoverride']")}
        for slot in ("font_l", "font_m", "font_s", "fixed"):
            self.assertEqual(fonts.get(slot), "DroidSansFallback.ttf")

        korean = xml_strings(ko)
        self.assertGreaterEqual(len(korean), 500)
        self.assertIn("yes", korean["yes_continue"].lower())
        # These contracts also run in a standalone checkout without upstream TWRP.
        expected = {
            "cpu_temp": ["%tw_cpu_temp%"], "battery_pct": ["%tw_battery%"],
            "current_boot_slot": ["%tw_active_slot%"], "twrp_watch_header": ["%tw_version%"],
            "installing_zip_xml": ["%tw_file%"], "error_opening_strerr": ["{1}", "{2}"],
            "file_progress": ["%llu", "%llu", "%i%%"],
            "size_progress": ["%llu", "%llu", "%i%%"],
        }
        for key, tokens in expected.items():
            self.assertEqual(placeholders(korean[key]), tokens, key)

    def test_korean_english_parity(self):
        if "TWRP_EN_XML" in os.environ:
            en_path = Path(os.environ["TWRP_EN_XML"])
        elif UPSTREAM:
            en_path = UPSTREAM / "gui/theme/common/languages/en.xml"
        else:
            self.skipTest("set TWRP_EN_XML or run in a synced TWRP tree")
        korean = xml_strings(ET.parse(RECOVERY / "twres/languages/ko.xml"))
        english = xml_strings(ET.parse(en_path))
        self.assertEqual(set(korean), set(english))
        for key, value in english.items():
            self.assertCountEqual(placeholders(korean[key]), placeholders(value), msg=key)

    def test_script_syntax(self):
        for directory in (RECOVERY, ETC, ROOT / "tools", VIRT):
            for script in sorted(directory.glob("*.sh")):
                with self.subTest(script=script):
                    subprocess.run(["sh", "-n", script], check=True)
        sources = [ROOT / "build.py", ROOT / "verify_source.py",
                   *(ROOT / "tools").glob("*.py"), *VIRT.glob("*.py")]
        with tempfile.TemporaryDirectory() as tmp:
            for index, source in enumerate(sources):
                with self.subTest(source=source):
                    py_compile.compile(str(source), cfile=f"{tmp}/{index}.pyc", doraise=True)

    def test_boot_slots(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "boot_slots"
            compile_cpp(ROOT / "tests/boot_slots.cpp", binary, libs=("-lz",), is_file=True)
            subprocess.run([binary], check=True)

    def test_bootctl_status(self):
        # Compile the actual status path with host doubles for HIDL and physical media.
        source = (ROOT / "bootctrl/BootCtlTool.cpp").read_text()
        status = source[source.index("int status() {"):source.index("int setActive(")]
        harness = r"""
#include "UfsSlotControl.h"
#include <cstdio>
namespace android::base {
std::string GetProperty(const char* key, const char* fallback) {
    const char* value = std::getenv(key);
    return value ? value : fallback;
}
}
using android::base::GetProperty;
struct Slot {
    int value;
    bool isOk() const { return value >= 0; }
    operator int() const { return value; }
};
struct Boot {
    Slot getCurrentSlot() { return {std::stoi(GetProperty("current", "0"))}; }
    Slot getActiveBootSlot() { return {std::stoi(GetProperty("active", "1"))}; }
    bool isSlotBootable(int) { return true; }
    bool isSlotMarkedSuccessful(int) { return false; }
};
Boot* getBootControlService() {
    static Boot boot;
    return std::getenv("no_hal") ? nullptr : &boot;
}
std::string boolResultText(bool value) {
    return GetProperty("flags", value ? "1" : "0");
}
bool gptValid(const char* path) { return GetProperty(path, "valid") == "valid"; }
bool readBootLun(uint8_t& lun) {
    lun = std::stoi(GetProperty("lun", "2"));
    return lun != 0;
}
namespace j706f { bool slotPopulated(uint32_t) { return true; } }
""" + status + "int main() { return status(); }\n"
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "status"
            compile_cpp(harness, binary)
            lab = {"ro.boot.j706f_lab": "1", "ro.boot.serialno": "lab",
                   "/dev/block/sde": "absent", "/dev/block/sda": "absent", "lun": "0"}
            for env, expected in (
                    (lab, 0), ({**lab, "flags": "unknown"}, 0), ({"flags": "unknown"}, 1),
                    ({**lab, "ro.boot.j706f_lab": "0"}, 1),
                    ({**lab, "ro.boot.serialno": ""}, 1), ({**lab, "no_hal": "1"}, 1),
                    ({**lab, "current": "2"}, 1), ({**lab, "active": "-1"}, 1),
                    ({}, 0), ({"lun": "1"}, 1), ({"active": "0", "lun": "1"}, 0),
                    ({"active": "0", "lun": "2"}, 1), ({"lun": "0"}, 1),
                    ({"/dev/block/sde": "invalid"}, 1), ({"/dev/block/sda": "invalid"}, 1),
                    ({"no_hal": "1"}, 1), ({"current": "-1"}, 1), ({"active": "2"}, 1)):
                with self.subTest(env=env):
                    result = subprocess.run([binary], env=env, capture_output=True, text=True, timeout=3)
                    self.assertEqual(result.returncode, expected, result.stdout + result.stderr)

    def test_virt_version_and_exclusive_modes(self):
        matches = runpy.run_path(str(VIRT / "suite.py"))["has_version"]
        version = "J706F-v1.1.8"
        start = "Starting TWRP 3.7.1_12-" + version
        self.assertTrue(matches(start + " on guest", version))
        self.assertTrue(matches(start + "-ab12345 on guest", version))
        for suffix in ("0", ".1", "-test", "_other"):
            self.assertFalse(matches(start + suffix + " on guest", version))
        result = subprocess.run([sys.executable, VIRT / "run.py", "image", "--kernel", "kernel",
                                 "--out", "out", "--peer", "peer", "--isolation", "--media", "fat32"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("not allowed with argument --isolation", result.stderr)

    def test_virt_ota_requires_fresh_gpt_refusal(self):
        policy = (VIRT / "policy.sh").read_text()
        probe = policy[policy.index("first_line="):policy.index('test "$(blockdev --getro')]
        probe = probe.replace("/tmp/", "./")
        allowed = "J706F: controlled A/B payload.bin OTA allowed\n"
        refused = "J706F: OTA preparation failed: J706F: GPT unavailable or busy\n"
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for rc, log, ok in ((0, allowed + refused, True), (1, allowed + refused, True),
                                (124, allowed + refused, False), (1, allowed, False),
                                (0, "", False), (1, refused, False)):
                with self.subTest(rc=rc, log=log):
                    (base / "recovery.log").write_text(allowed + refused)
                    (base / "new").write_text(log)
                    stub = 'set -eu\ntimeout() { cat new >>recovery.log; return "$rc"; }\n'
                    result = subprocess.run(["sh", "-c", f"rc={rc}\n" + stub + probe],
                                            cwd=base, capture_output=True, timeout=3)
                    self.assertEqual(result.returncode == 0, ok, result.stderr)

    def test_virt_suite_policy_alignment(self):
        suite = (VIRT / "suite.py").read_text()
        policy = (VIRT / "policy.sh").read_text()
        isolation = (VIRT / "isolation.sh").read_text()
        marker = "PASS 2-tier policy enforced controlled writes and protected partitions"
        self.assertIn(marker, suite)
        self.assertIn(marker, policy)
        self.assertIn("J706F: controlled update-binary ZIP allowed", policy)
        self.assertIn("J706F: controlled A/B payload.bin OTA allowed", policy)
        self.assertIn("j706f-wipe --check-policy", policy)
        self.assertIn("J706F: controlled factory reset failed:", policy)
        self.assertIn("fscrypt_v1_parser=ready", isolation)

    def test_media_mount_ownership(self):
        script = (ETC / "j706f-data.sh").read_text()
        script = script.replace("/proc/mounts", "mounts").replace("/proc/self/mountinfo", "mountinfo")
        script = script.replace("/tmp/j706f-", "./j706f-").replace("/system/bin/orsin", "orsin")
        script = script.replace("! -d /data/media/0", "! -d media").replace("! -L /sdcard", "! -L sdcard")
        stubs = """
            id() { echo 0; }
            stat() { echo tmpfs; }
            getprop() { case "$1" in ro.boot.slot_suffix) echo _a;; init.svc.recovery) echo running;; esac; }
            cat() { echo 8:15; }
            mkdir() { :; }
            rmdir() { :; }
            rm() { :; }
            sh() { test "$*" = "/system/etc/j706f-security.sh stop"; }
            mount() { echo mount >>calls; }
            umount() { echo umount >>calls; }
        """
        owned = "21 1 8:15 /media/0 /sdcard ro - f2fs disk ro\n"
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "awk").symlink_to(shutil.which("awk"))
            (base / "media").mkdir()
            (base / "mounts").write_text("disk /sdcard none ro\n")
            decrypt = base / "j706f-decrypt"
            decrypt.write_text("#!/bin/sh\necho decrypt >>calls\nexit 1\n")
            decrypt.chmod(0o700)
            functions = script.split('case "${1:-}" in', 1)[0]
            for info in (owned.replace("8:15", "7:1"), owned.replace("/media/0", "/other"),
                         owned + owned, ""):
                (base / "mountinfo").write_text(info)
                for operation in ("bind_media_ro", "lock_session"):
                    with self.subTest(info=info, operation=operation):
                        result = subprocess.run(["/bin/sh", "-c", stubs + functions + "\n" + operation],
                                                env={"PATH": tmp}, cwd=base, text=True,
                                                capture_output=True, timeout=3)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("unexpected /sdcard mount", result.stderr)
                        self.assertFalse((base / "calls").exists())

            (base / "mountinfo").write_text(owned.replace("8:15", "7:1"))
            for symlink in (False, True):
                if symlink:
                    (base / "sdcard").symlink_to("media")
                for action in ("de-init", "unlock", "unlock-stdin", "ce-stdin"):
                    with self.subTest(symlink=symlink, action=action):
                        data = "disk /data f2fs ro\n" if action == "ce-stdin" else ""
                        (base / "mounts").write_text(data + ("" if symlink else "disk /sdcard none ro\n"))
                        result = subprocess.run(["/bin/sh", "-c", stubs + script, "helper", action],
                                                env={"PATH": tmp}, cwd=base, text=True,
                                                capture_output=True, timeout=3)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("/sdcard symlink" if symlink else "foreign /sdcard", result.stderr)
                        self.assertFalse((base / "calls").exists())

    def test_wipe_decryption_state_and_ota_slot_display(self):
        for method, operation, following in (
                ("Factory_Reset", "controlledFactoryReset", "Wipe_Dalvik_Cache"),
                ("Format_Data", "controlledFormatData", "Wipe_Media_From_Data")):
            with self.subTest(method=method):
                code = patch_live_text(f"int TWPartitionManager::{method}(void) {{",
                                       f"int TWPartitionManager::{following}(void) {{")
                self.assertEqual(code.count("TW_IS_DECRYPTED"), 1)
                self.assertIn(f'if (!Stop_MTP_Child()) return false; '
                              f'const bool ok = j706f::{operation}(&err); '
                              'if (ok || access("/tmp/j706f-lock-type", F_OK) != 0) '
                              'DataManager::SetValue(TW_IS_DECRYPTED, 0);', " ".join(code.split()))
        sync = patch_live_text("void TWPartitionManager::Sync_Active_Slot_Display(",
                               "bool TWPartitionManager::Set_Active_Slot(")
        self.assertIn("Active_Slot_Display = Slot;", sync)
        self.assertIn('DataManager::SetValue("tw_active_slot", Slot);', sync)
        self.assertNotIn("Update_System_Details(", sync)

    def test_recovery_relock_caller_and_gui_reset(self):
        policy = (ROOT / "bootctrl/RecoveryPolicy.h").read_text()
        helper = policy[policy.index("int runDataHelper("):]
        self.assertLess(helper.index('setenv("J706F_DATA_CALLER", "recovery", 1)'), helper.index("execv("))
        handler = patch_live_text('if (strcmp(command, "j706f-stop-mtp")', "ors_command_done();")
        self.assertIn("PartitionManager.Stop_MTP_Child()", handler)
        self.assertRegex(handler, r"if \(stopped\)\s+DataManager::SetValue\(TW_IS_DECRYPTED, 0\)")

    def test_data_session_lock(self):
        script = (ETC / "j706f-data.sh").read_text()
        # Use a private mount table and private session files. The restricted
        # PATH has no real mount, umount, Android service or decrypt command.
        script = script.replace("/proc/mounts", "mounts").replace("/tmp/j706f-", "./j706f-")
        script = script.replace("/proc/self/mountinfo", "mountinfo").replace("/system/bin/orsin", "orsin")
        commands = {
            "cat": 'test "$1" = /sys/class/block/sda15/dev; echo 8:15',
            "id": "echo 0",
            "stat": "echo tmpfs",
            "getprop": 'case "$1" in ro.boot.slot_suffix) echo _a;; init.svc.recovery) echo running;; esac',
            "twrp": """
                test "$1" = j706f-stop-mtp
                echo stop-mtp >>calls
                if [ "$FAIL" = mtp ]; then echo busy; exit 0; fi
                if [ -d j706f-mtp-active ]; then rmdir j706f-mtp-active; fi
                echo J706F_MTP_STOPPED
            """,
            "sh": """
                test "$*" = "/system/etc/j706f-security.sh stop"
                echo stop-hal >>calls
                test "$FAIL" != hal
            """,
            "umount": """
                echo "umount $1" >>calls
                if [ "$1" = "/$FAIL" ]; then exit 1; fi
                awk -v m="$1" '$2 != m' mounts >remaining
                mv remaining mounts
            """,
            "j706f-fbe": """
                test "$1" = --unmount-vendor
                test "$FAIL" != vendor
                umount /vendor
            """,
            "j706f-decrypt": """
                test "$#" = 1 && test "$1" = --evict-stdin
                read -r ref
                test "$ref" = abcdef
                echo evict >>calls
                test "$FAIL" != evict
            """,
        }
        expected = ["stop-mtp", "umount /sdcard", "evict", "umount /data", "stop-hal", "umount /vendor"]
        failures = {"mtp": 1, "sdcard": 2, "evict": 3, "data": 4, "hal": 5, "vendor": 5,
                    "foreign": 6, "none": 6}
        cases = [(fault, steps, True, "") for fault, steps in failures.items()]
        cases.extend([("none", 6, False, ""), ("none", 6, False, "recovery")])
        for failure, steps, active, caller in cases:
            with self.subTest(failure=failure, active=active, caller=caller), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                for name in ("awk", "mv", "rm", "mkdir", "rmdir", "timeout"):
                    (base / name).symlink_to(shutil.which(name))
                for name, body in commands.items():
                    command = base / name
                    command.write_text("#!/bin/sh\nset -eu\n" + body + "\n")
                    command.chmod(0o700)
                refs = base / "j706f-fbe-refs"
                lock = base / "j706f-lock-type"
                pending = base / "j706f-relocking"
                dev = "7:1" if failure == "foreign" else "8:15"
                (base / "mountinfo").write_text(f"21 1 {dev} /media/0 /sdcard ro - f2fs disk ro\n")
                if active:
                    (base / "j706f-mtp-active").mkdir()
                else:
                    os.mkfifo(base / "orsin")
                refs.write_text("abcdef\n")
                lock.write_text("unlocked\n")
                mounts = base / "mounts"
                mounts.write_text("dev /data f2fs ro\ndev /sdcard none ro\ndev /vendor ext4 ro\n")

                def run(fault):
                    result = subprocess.run(
                        ["/bin/sh", "-c", script, "j706f-data.sh", "lock"], cwd=base,
                        env={"PATH": tmp, "FAIL": fault, "J706F_DATA_CALLER": caller},
                        text=True, capture_output=True, timeout=3)
                    self.assertNotIn("abcdef", result.stdout + result.stderr)
                    return result

                result = run(failure)
                self.assertEqual(result.returncode == 0, failure == "none", result.stderr)
                calls = expected[1 if caller else 0:steps]
                if failure == "foreign":
                    calls.remove("umount /sdcard")
                    self.assertIn("unexpected /sdcard mount", result.stderr)
                    self.assertEqual(mounts.read_text(), "dev /sdcard none ro\n")
                    self.assertFalse(refs.exists())
                    self.assertFalse(lock.exists())
                    mounts.write_text("")  # The foreign mount owner releases it before retry.
                self.assertEqual((base / "calls").read_text().splitlines(), calls)
                self.assertEqual(pending.exists(), failure != "none")
                if steps <= 4:
                    self.assertIn("/data", mounts.read_text())
                    self.assertEqual(refs.read_text(), "abcdef\n")
                if failure != "none":
                    retry = run("none")
                    self.assertEqual(retry.returncode, 0, retry.stderr)
                self.assertEqual(mounts.read_text(), "")
                for state in (pending, refs, lock, base / "j706f-data-operation"):
                    self.assertFalse(state.exists())
                # Never discard pending references if /data vanished externally.
                refs.write_text("abcdef\n")
                self.assertNotEqual(run("none").returncode, 0)
                self.assertTrue(refs.exists())


if __name__ == "__main__":
    unittest.main()
