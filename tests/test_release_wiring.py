"""Release configuration, verifier behavior and recovery integration tests."""

import argparse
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

from test_helpers import ROOT, compile_cpp

with mock.patch.object(sys, "path", [str(ROOT), *sys.path]):
    import verify_source

RECOVERY = ROOT / "recovery/root"
VIRT = ROOT / "tests/virt"


class ReleaseWiringTest(unittest.TestCase):
    def test_build_configuration(self):
        board = (ROOT / "BoardConfig.mk").read_text()
        self.assertRegex(board, r"(?m)^TW_DEVICE_VERSION\s*:=\s*J706F-v1\.1\.5$")
        self.assertRegex(board, r"(?m)^TW_EXTRA_LANGUAGES\s*:=\s*true$")

        product = (ROOT / "twrp_J706F.mk").read_text().replace("\\\n", " ")

        def product_items(name):
            values = re.findall(rf"^{name}\s*[+:]?=(.*)$", product, re.M)
            return {item for value in values for item in value.split("#")[0].split()}

        tools = {
            "j706f-bootctl": "BootCtlTool.cpp", "j706f-profile": "ProfileTool.cpp",
            "j706f-wipe": "WipeTool.cpp", "j706f-fbe": "FbeStatus.cpp",
            "j706f-stage": "StageMedia.cpp", "j706f-decrypt": "DecryptData.cpp",
        }
        self.assertLessEqual(set(tools) | {"update_engine_sideload"}, product_items("PRODUCT_PACKAGES"))
        for name in ("j706f-row.sha256", "j706f-zui14.sha256", "j706f-profiles.conf"):
            self.assertIn(f"device/lenovo/J706F/recovery/root/{name}:recovery/root/system/etc/{name}",
                          product_items("PRODUCT_COPY_FILES"))

        modules = {}
        for block in (ROOT / "bootctrl/Android.mk").read_text().split("include $(CLEAR_VARS)"):
            if "include $(BUILD_EXECUTABLE)" in block:
                fields = dict(re.findall(r"^(LOCAL_\w+)\s*:=\s*(.+)$", block, re.M))
                modules[fields["LOCAL_MODULE"]] = fields
        for name, source in tools.items():
            with self.subTest(tool=name):
                module = modules[name]
                self.assertIn(source, module["LOCAL_SRC_FILES"].split())
                self.assertEqual(module["LOCAL_MODULE_PATH"], "$(TARGET_RECOVERY_ROOT_OUT)/system/bin")
                self.assertLessEqual({"-Wall", "-Wextra", "-Werror", "-std=c++17"},
                                     set(module["LOCAL_CPPFLAGS"].split()))

    def test_verifier_releases_and_default(self):
        versions = {"v1.0", "v1.0.1", "v1.0.2", "v1.1.0", "v1.1.1", "v1.1.2", "v1.1.3", "v1.1.4", "v1.1.5"}
        self.assertEqual(set(verify_source.RELEASES), versions)
        # Capture the configured CLI before it starts reading recovery images.
        with mock.patch.object(argparse.ArgumentParser, "parse_args", autospec=True,
                               side_effect=StopIteration) as parse:
            with self.assertRaises(StopIteration):
                runpy.run_path(str(ROOT / "verify_source.py"), run_name="__main__")
        parser = parse.call_args.args[0]
        required = ["--stock", "stock", "--image", "image", "--tools", "tools"]
        self.assertEqual(parser.parse_args(required).version, "v1.1.5")
        for version in versions:
            with self.subTest(version=version):
                args = parser.parse_args([*required, "--version", version])
                self.assertEqual(args.version, version)
                self.assertEqual(verify_source.RELEASES[version].has_v1_1_ota_and_media,
                                 version in ("v1.1.0", "v1.1.1", "v1.1.2", "v1.1.3", "v1.1.4", "v1.1.5"))

    def test_removable_partition_map(self):
        fstab = (ROOT / "recovery/recovery.fstab").read_text()
        legacy = fstab.replace("rw,nosuid,nodev", "ro,nosuid,nodev")
        options = dict(usb_otg=True, media=True, backups=True, flash_os=True)
        for text, writable in ((fstab, True), (legacy, False)):
            with self.subTest(writable=writable):
                verify_source.check_partition_map(text, writable_media=writable, **options)
                with self.assertRaises(ValueError):
                    verify_source.check_partition_map(text, writable_media=not writable, **options)
        # Historical v1.0..v1.0.2 images may carry an older comment in recovery.fstab.
        legacy_comment = legacy.replace(
            "# Controlled active-slot flashing: boot/recovery/dtbo use flashimg=1, vbmeta/vbmeta_system use flashimg=0.",
            "# Historical comment",
        )
        base_files = {
            "prop.default": b"ro.boot.dynamic_partitions=true\n",
            "system/etc/init/lpdumpd.rc": b"service lpdumpd /system/bin/lpdumpd\n",
            "system/etc/init/servicemanager.rc":
                b"start servicemanager\nservice servicemanager /system/bin/servicemanager\n",
        }
        verify_source.check_dynamic_partitions(
            {**base_files, "system/etc/recovery.fstab": fstab.encode()}, writable_media=True)
        verify_source.check_dynamic_partitions(
            {**base_files, "system/etc/recovery.fstab": legacy_comment.encode()}, writable_media=False)

    def test_shipped_vendor_pins(self):
        for name in ("j706f-row.sha256", "j706f-zui14.sha256"):
            with self.subTest(name=name):
                pins = (RECOVERY / name).read_bytes()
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
            path = Path(tmp) / "recovery/root" / name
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

        security = (RECOVERY / "j706f-security.sh").read_text()
        self.assertIn("j706f-profile --env /vendor", security)
        self.assertIn('sha256sum -c "$PIN_FILE"', security)
        self.assertIn("HAL_KEYMASTER", security)
        self.assertIn("hidl_4_1", security)
        self.assertIn("km_svc=j706f-keymaster-41", security)
        self.assertIn("hidl android.hardware.keymaster@4.1::IKeymasterDevice/default registered",
                      security)
        self.assertIn('"$km_svc"', security)
        self.assertIn('"$km_reg"', security)

        profiles = (RECOVERY / "j706f-profiles.conf").read_text()
        sections = dict(re.findall(r"^# Profile: (\w+)\n(.*?)(?=^# Profile:|\Z)",
                                   profiles, re.M | re.S))
        for profile, filename in (("row_a11_s630601", "j706f-row.sha256"),
                                  ("zui14_a12", "j706f-zui14.sha256")):
            self.assertIn("strict_sha256", sections[profile])
            self.assertIn(filename, sections[profile])
        self.assertIn("4.1", sections["zui14_a12"])
        self.assertIn("dynamic_elf_verified", sections["custom_rom"])
        self.assertIn("fail-closed", profiles.lower())

    def test_korean_language_pack(self):
        ko = ET.parse(RECOVERY / "twres/languages/ko.xml")
        self.assertEqual(ko.findtext("display"), "Korean")
        fonts = {r.get("name"): r.get("filename")
                 for r in ko.findall("./resources/resource[@type='fontoverride']")}
        for slot in ("font_l", "font_m", "font_s", "fixed"):
            self.assertEqual(fonts.get(slot), "DroidSansFallback.ttf")

        def strings(xml):
            return {s.attrib["name"]: s.text or "" for s in xml.findall("./resources/string")}

        def placeholders(value):
            return re.findall(r"\{\d+\}|%tw_\w+%|%llu|%i%%", value)

        korean = strings(ko)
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
        en_path = ROOT.parent / "work/bootable_recovery/gui/theme/common/languages/en.xml"
        if en_path.is_file():
            english = strings(ET.parse(en_path))
            self.assertEqual(korean.keys(), english.keys())
            for key, value in english.items():
                self.assertCountEqual(placeholders(korean[key]), placeholders(value), key)

    def test_script_syntax(self):
        for directory in (RECOVERY, ROOT / "tools", VIRT):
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

    def test_data_session_lock(self):
        script = (RECOVERY / "j706f-data.sh").read_text()
        # Use a private mount table and private session files. The restricted
        # PATH has no real mount, umount, Android service or decrypt command.
        script = script.replace("/proc/mounts", "mounts").replace("/tmp/j706f-", "./j706f-")
        commands = {
            "getprop": 'echo _a',
            "sh": 'test "$*" = "/system/etc/j706f-security.sh stop"',
            "umount": """
                echo "umount $1" >> calls
                if [ "$1" = /sdcard ] && [ "$FAIL" = sdcard ]; then exit 1; fi
                awk -v m="$1" '$2 != m' mounts > remaining
                mv remaining mounts
            """,
            "j706f-decrypt": """
                echo "$*" >> calls
                test "$1" = --evict && test "$FAIL" != evict
            """,
        }
        for failure in ("sdcard", "evict", "none"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                for name in ("awk", "mv", "rm"):
                    (base / name).symlink_to(shutil.which(name))
                for name, body in commands.items():
                    command = base / name
                    command.write_text("#!/bin/sh\nset -eu\n" + body + "\n")
                    command.chmod(0o700)

                refs = base / "j706f-fbe-refs"
                lock = base / "j706f-lock-type"
                refs.write_text("abcdef\n")
                lock.write_text("unlocked\n")
                (base / "mounts").write_text("dev /data f2fs ro\ndev /sdcard none ro\ndev /vendor ext4 ro\n")
                result = subprocess.run(
                    ["/bin/sh", "-c", script, "j706f-data.sh", "lock"], cwd=base,
                    env={"PATH": tmp, "FAIL": failure}, text=True, capture_output=True,
                )
                calls = (base / "calls").read_text().splitlines()
                self.assertIn("umount /sdcard", calls)
                if failure == "none":
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("--evict abcdef", calls)
                    self.assertEqual((base / "mounts").read_text(), "")
                    self.assertFalse(refs.exists())
                    self.assertFalse(lock.exists())
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(lock.read_text(), "unlocked\n")
                    if failure == "evict":
                        self.assertIn("--evict abcdef", calls)
                        self.assertEqual(refs.read_text(), "abcdef\n")
                        # Retrying lock after /data unmounted must NOT silently discard retained refs.
                        retry = subprocess.run(
                            ["/bin/sh", "-c", script, "j706f-data.sh", "lock"], cwd=base,
                            env={"PATH": tmp, "FAIL": "none"}, text=True, capture_output=True,
                        )
                        self.assertNotEqual(retry.returncode, 0)
                        self.assertEqual(refs.read_text(), "abcdef\n")
                        self.assertEqual(lock.read_text(), "unlocked\n")


if __name__ == "__main__":
    unittest.main()
