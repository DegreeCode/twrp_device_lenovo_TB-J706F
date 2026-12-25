"""Host tests for Beta 6-2 multi-firmware / ROM security profile support."""

import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

ROW_INCREMENTAL = "TB-J706F_USR_S630601_2308281216_Q00067_ROW"

F2FS_INLINE = (
    "/dev/block/by-name/userdata /data f2fs "
    "noatime,nosuid,nodev,discard,inlinecrypt "
    "latemount,wait,check,formattable,fileencryption=ice,wrappedkey\n"
)
F2FS_INLINE_METADATA = (
    F2FS_INLINE.replace(
        "fileencryption=ice,wrappedkey",
        "fileencryption=ice,wrappedkey,metadata_encryption=aes-256-xts",
    )
)
EXT4_INLINE = (
    "/dev/block/by-name/userdata /data ext4 "
    "noatime,nosuid,nodev,inlinecrypt "
    "latemount,wait,check,formattable,fileencryption=ice\n"
)
VFAT = (
    "/dev/block/by-name/userdata /data vfat defaults "
    "latemount,wait,check\n"
)
EMMC_DECOY = (
    "/dev/block/by-name/userdata /data ext4 noatime "
    "latemount,check,fileencryption=ice,metadata_encryption=aes-256-xts\n"
)


def arm64_elf(machine=0xB7):
    header = (
        b"\x7fELF"
        + bytes([2, 1, 1, 0])
        + b"\x00" * 8
        + struct.pack("<HHI", 2, machine, 1)
    )
    return header + b"\x00" * (64 - len(header))


ELF_OK = arm64_elf()
ELF_X86 = arm64_elf(0x3E)


def hidl_manifest(km_version="4.0"):
    return f"""<manifest version="1.0" type="device">
  <hal format="hidl">
    <name>android.hardware.keymaster</name>
    <transport>hwbinder</transport>
    <version>{km_version}</version>
    <interface><name>IKeymasterDevice</name><instance>default</instance></interface>
  </hal>
  <hal format="hidl">
    <name>android.hardware.gatekeeper</name>
    <transport>hwbinder</transport>
    <version>1.0</version>
    <interface><name>IGatekeeper</name><instance>default</instance></interface>
  </hal>
</manifest>
"""


KEYMINT_AIDL_MANIFEST = """<manifest version="1.0" type="device">
  <hal format="aidl">
    <name>android.hardware.security.keymint</name>
    <version>1</version>
    <fqname>IKeyMintDevice/default</fqname>
  </hal>
  <hal format="hidl">
    <name>android.hardware.gatekeeper</name>
    <version>1.0</version>
  </hal>
</manifest>
"""


def standard_binaries(km_version="4.0"):
    return {
        "bin/qseecomd": ELF_OK,
        "bin/hw/vendor.qti.hardware.qseecom@1.0-service": ELF_OK,
        f"bin/hw/android.hardware.keymaster@{km_version}-service-qti": ELF_OK,
        "bin/hw/android.hardware.gatekeeper@1.0-service-qti": ELF_OK,
    }


def make_props(**overrides):
    props = {
        "ro.vendor.build.type": "user",
        "ro.vendor.build.version.incremental": ROW_INCREMENTAL,
        "ro.vendor.build.version.release": "11",
        "ro.vendor.build.version.sdk": "30",
        "ro.vendor.build.security_patch": "2023-08-05",
        "ro.product.vendor.device": "J706F",
    }
    props.update(overrides)
    return props


def make_fixture(base, name, *, props=None, fstabs=None, manifests=None,
                 binaries=None):
    root = base / name
    (root / "etc").mkdir(parents=True, exist_ok=True)
    if props is not None:
        text = "".join(f"{key}={value}\n" for key, value in props.items())
        (root / "build.prop").write_text(text)
    for fstab_name, content in (fstabs or {}).items():
        (root / "etc" / fstab_name).write_text(content)
    for rel, content in (manifests or {}).items():
        target = root / "etc" / "vintf" / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    for rel, content in (binaries or {}).items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    return root


HARNESS = r"""
#include "RomProfile.h"

#include <cstdlib>
#include <cstdio>
#include <string>

static void check(bool condition, const char* label) {
    if (!condition) {
        std::fprintf(stderr, "FAIL: %s\n", label);
        std::exit(1);
    }
}

static void expectRejected(const RomProfileResult& r, const std::string& reason,
                           const char* label) {
    check(!r.unlock_supported, label);
    check(r.reason == reason, label);
}

int main(int argc, char** argv) {
    check(argc == 2, "fixture root argument");
    const std::string base = argv[1];
    const std::string etc = base + "/etc";

    // 1. Exact ROW S630601 Android 11 fixture with decoy fstab.emmc.
    {
        const RomProfileResult r = detectRomProfile(base + "/row_a11", etc);
        check(r.profile_id == "row_a11_s630601", "row profile id");
        check(r.pin_mode == "strict_sha256", "row pin mode");
        check(r.pin_file == etc + "/j706f-row.sha256", "row pin file");
        check(r.vendor_device == "J706F", "row device");
        check(r.vendor_incremental ==
                  "TB-J706F_USR_S630601_2308281216_Q00067_ROW",
              "row incremental");
        check(r.vendor_release == "11", "row release");
        check(r.vendor_type == "user", "row type");
        check(r.vendor_patchlevel == "2023-08-05", "row patchlevel");
        check(r.vendor_sdk == 30, "row sdk");
        check(r.hal_keymaster == "hidl_4_0", "row keymaster");
        check(r.hal_gatekeeper == "hidl_1_0", "row gatekeeper");
        check(r.fstab_source == "fstab.default", "row fstab source");
        check(r.data_fs == "f2fs", "row data fs");
        check(r.data_mount_opts == "ro,inlinecrypt,disable_roll_forward",
              "row data mount opts");
        check(r.fileencryption == "ice", "row fileencryption");
        check(r.metadata_encryption == "none", "row metadata encryption");
        check(r.elf_verified, "row elf verified");
        check(r.unlock_supported, "row unlock supported");
        check(r.reason.empty(), "row reason");
    }

    // 2a. ZUI 14 Android 12 with AIDL KeyMint fails closed.
    {
        const RomProfileResult r = detectRomProfile(base + "/zui_aidl", etc);
        check(r.profile_id == "zui14_a12", "zui aidl profile");
        check(r.pin_mode == "dynamic_elf_verified", "zui aidl pin mode");
        check(r.pin_file.empty(), "zui aidl pin file");
        check(r.hal_keymaster == "aidl_keymint", "zui aidl keymaster");
        check(r.hal_gatekeeper == "hidl_1_0", "zui aidl gatekeeper");
        expectRejected(r, "keymint_aidl_not_yet_supported", "zui aidl rejected");
    }

    // 2b. ZUI 14 Android 12 with HIDL Keymaster 4.0, no metadata encryption.
    {
        const RomProfileResult r = detectRomProfile(base + "/zui_hidl40", etc);
        check(r.profile_id == "zui14_a12", "zui hidl profile");
        check(r.pin_mode == "dynamic_elf_verified", "zui hidl pin mode");
        check(r.pin_file.empty(), "zui hidl pin file");
        check(r.hal_keymaster == "hidl_4_0", "zui hidl keymaster");
        check(r.hal_gatekeeper == "hidl_1_0", "zui hidl gatekeeper");
        check(r.fstab_source == "fstab.default", "zui hidl fstab");
        check(r.data_fs == "f2fs", "zui hidl data fs");
        check(r.data_mount_opts == "ro,inlinecrypt,disable_roll_forward",
              "zui hidl opts");
        check(r.metadata_encryption == "none", "zui hidl metadata");
        check(r.elf_verified, "zui hidl elf");
        check(r.unlock_supported, "zui hidl unlock");
        check(r.reason.empty(), "zui hidl reason");
    }

    // 2b-2. ZUI 14 Android 12 with HIDL Keymaster 4.1 is now supported.
    {
        const RomProfileResult r = detectRomProfile(base + "/zui_hidl41", etc);
        check(r.profile_id == "zui14_a12", "zui 41 profile");
        check(r.pin_mode == "dynamic_elf_verified", "zui 41 pin mode");
        check(r.hal_keymaster == "hidl_4_1", "zui 41 keymaster");
        check(r.hal_gatekeeper == "hidl_1_0", "zui 41 gatekeeper");
        check(r.metadata_encryption == "none", "zui 41 metadata");
        check(r.elf_verified, "zui 41 elf");
        check(r.unlock_supported, "zui 41 unlock");
        check(r.reason.empty(), "zui 41 reason");
    }

    // 2c. ZUI detection through fingerprint with optional Strict pin file.
    {
        const RomProfileResult r =
            detectRomProfile(base + "/zui_fingerprint", etc);
        check(r.profile_id == "zui14_a12", "zui fingerprint profile");
        check(r.unlock_supported, "zui fingerprint unlock");
        const RomProfileResult pinned =
            detectRomProfile(base + "/zui_hidl40", base + "/etc_zui");
        check(pinned.profile_id == "zui14_a12", "zui pin profile");
        check(pinned.pin_mode == "strict_sha256", "zui pin mode");
        check(pinned.pin_file == base + "/etc_zui/j706f-zui14.sha256",
              "zui pin file");
        check(pinned.unlock_supported, "zui pin unlock");
        const RomProfileResult km41Pinned =
            detectRomProfile(base + "/zui_hidl41", base + "/etc_zui");
        check(km41Pinned.profile_id == "zui14_a12", "zui km41 pinned profile");
        check(km41Pinned.hal_keymaster == "hidl_4_1", "zui km41 pinned keymaster");
        check(km41Pinned.pin_mode == "dynamic_elf_verified",
              "zui km41 never static pinned");
        check(km41Pinned.pin_file.empty(), "zui km41 pin file cleared");
        check(km41Pinned.unlock_supported, "zui km41 pinned unlock");
    }

    // 3a. LineageOS custom ROM with ext4 and HIDL Keymaster 4.0.
    {
        const RomProfileResult r = detectRomProfile(base + "/custom_ext4", etc);
        check(r.profile_id == "custom_rom", "custom ext4 profile");
        check(r.pin_mode == "dynamic_elf_verified", "custom ext4 pin mode");
        check(r.pin_file.empty(), "custom ext4 pin file");
        check(r.hal_keymaster == "hidl_4_0", "custom ext4 keymaster");
        check(r.hal_gatekeeper == "hidl_1_0", "custom ext4 gatekeeper");
        check(r.data_fs == "ext4", "custom ext4 fs");
        check(r.data_mount_opts == "ro,noload", "custom ext4 opts");
        check(r.metadata_encryption == "none", "custom ext4 metadata");
        check(r.elf_verified, "custom ext4 elf");
        check(r.unlock_supported, "custom ext4 unlock");
        check(r.reason.empty(), "custom ext4 reason");
    }

    // 3b. Custom ROM with metadata encryption fails closed.
    {
        const RomProfileResult r = detectRomProfile(base + "/custom_meta", etc);
        check(r.profile_id == "custom_rom", "custom meta profile");
        check(r.metadata_encryption == "aes-256-xts", "custom meta value");
        expectRejected(r, "metadata_encryption_not_yet_supported",
                       "custom meta rejected");
    }

    // 4. Fail-closed rejections.
    {
        const RomProfileResult sweet = detectRomProfile(base + "/sweet", etc);
        check(sweet.profile_id == "unknown", "sweet unknown");
        check(sweet.pin_mode == "denied", "sweet denied pin");
        check(sweet.vendor_device == "sweet", "sweet device reported");
        expectRejected(sweet, "unexpected_vendor_device", "sweet rejected");

        const RomProfileResult missing =
            detectRomProfile(base + "/missing_buildprop", etc);
        check(missing.profile_id == "unknown", "missing buildprop unknown");
        expectRejected(missing, "missing_build_prop", "missing buildprop");

        const RomProfileResult escape =
            detectRomProfile(base + "/row_escape", etc);
        check(escape.profile_id == "row_a11_s630601", "escape profile");
        check(!escape.elf_verified, "escape elf false");
        expectRejected(escape, "hal_elf_verification_failed", "escape rejected");

        const RomProfileResult badarch =
            detectRomProfile(base + "/row_badarch", etc);
        check(badarch.profile_id == "row_a11_s630601", "badarch profile");
        check(!badarch.elf_verified, "badarch elf false");
        expectRejected(badarch, "hal_elf_verification_failed",
                       "badarch rejected");

        const RomProfileResult nonelf =
            detectRomProfile(base + "/row_nonelf", etc);
        check(!nonelf.elf_verified, "nonelf elf false");
        expectRejected(nonelf, "hal_elf_verification_failed",
                       "nonelf rejected");

        const RomProfileResult world =
            detectRomProfile(base + "/row_world_writable", etc);
        check(!world.elf_verified, "world-writable elf false");
        expectRejected(world, "hal_elf_verification_failed",
                       "world-writable rejected");

        const RomProfileResult missingHal =
            detectRomProfile(base + "/row_missing_hal", etc);
        check(!missingHal.elf_verified, "missing hal elf false");
        expectRejected(missingHal, "hal_elf_verification_failed",
                       "missing hal rejected");

        const RomProfileResult vfat = detectRomProfile(base + "/row_vfat", etc);
        check(vfat.profile_id == "row_a11_s630601", "vfat profile");
        check(vfat.fstab_source == "fstab.default", "vfat fstab source");
        check(vfat.data_fs == "unknown", "vfat data fs");
        check(vfat.data_mount_opts.empty(), "vfat opts");
        expectRejected(vfat, "unsupported_data_fs", "vfat rejected");

        const RomProfileResult emmc =
            detectRomProfile(base + "/row_emmc_only", etc);
        check(emmc.profile_id == "row_a11_s630601", "emmc profile");
        check(emmc.fstab_source.empty(), "emmc fstab source");
        check(emmc.data_fs == "unknown", "emmc data fs");
        check(emmc.data_mount_opts.empty(), "emmc opts");
        check(emmc.metadata_encryption == "none", "emmc decoy ignored");
        expectRejected(emmc, "unsupported_data_fs", "emmc rejected");
    }

    // Direct ELF helper checks.
    {
        std::string err;
        check(verifyArm64ElfUnderRoot(base + "/row_a11", "bin/qseecomd", &err),
              "direct valid arm64 elf");
        err.clear();
        check(!verifyArm64ElfUnderRoot(
                  base + "/row_escape",
                  "bin/hw/android.hardware.gatekeeper@1.0-service-qti", &err),
              "direct symlink escape rejected");
        check(!err.empty(), "symlink escape error");
        err.clear();
        check(!verifyArm64ElfUnderRoot(
                  base + "/row_badarch",
                  "bin/hw/android.hardware.keymaster@4.0-service-qti", &err),
              "direct non-arm64 rejected");
        err.clear();
        check(!verifyArm64ElfUnderRoot(base + "/row_a11", "../outside_elf", &err),
              "direct traversal rejected");
        err.clear();
        check(!verifyArm64ElfUnderRoot(base + "/row_a11", "bin/missing", &err),
              "direct missing rejected");
    }
    return 0;
}
"""


class Beta6MultiRomTest(unittest.TestCase):
    def _make_fixtures(self, base):
        etc = base / "etc"
        etc.mkdir()
        (etc / "j706f-row.sha256").write_text("dummy\n")
        etc_zui = base / "etc_zui"
        etc_zui.mkdir()
        (etc_zui / "j706f-zui14.sha256").write_text("dummy\n")

        (base / "outside_elf").write_bytes(ELF_OK)

        make_fixture(
            base, "row_a11", props=make_props(),
            fstabs={
                "fstab.default": F2FS_INLINE,
                "fstab.qcom": F2FS_INLINE,
                "fstab.emmc": EMMC_DECOY,
            },
            manifests={"manifest.xml": hidl_manifest("4.0")},
            binaries={
                **standard_binaries("4.0"),
                "bin/hw/android.hardware.keymaster@4.1-service-qti": ELF_OK,
            },
        )

        make_fixture(
            base, "zui_aidl",
            props=make_props(**{
                "ro.vendor.build.version.incremental":
                    "14.0.280_230626",
                "ro.vendor.build.version.release": "12",
                "ro.vendor.build.version.sdk": "31",
            }),
            fstabs={"fstab.default": F2FS_INLINE},
            manifests={"manifest.xml": KEYMINT_AIDL_MANIFEST},
            binaries=standard_binaries("4.0"),
        )

        zui_props = make_props(**{
            "ro.vendor.build.version.incremental":
                "14.0.280_230626",
            "ro.vendor.build.version.release": "12",
            "ro.vendor.build.version.sdk": "32",
        })
        make_fixture(
            base, "zui_hidl40", props=zui_props,
            fstabs={"fstab.default": F2FS_INLINE},
            manifests={"manifest/platform.xml": hidl_manifest("4.0")},
            binaries=standard_binaries("4.0"),
        )

        make_fixture(
            base, "zui_hidl41",
            props=make_props(**{
                "ro.vendor.build.version.incremental":
                    "14.0.280_230626",
                "ro.vendor.build.version.release": "12",
                "ro.vendor.build.version.sdk": "32",
            }),
            fstabs={"fstab.default": F2FS_INLINE},
            manifests={"manifest/platform.xml": hidl_manifest("4.1")},
            binaries=standard_binaries("4.1"),
        )

        make_fixture(
            base, "zui_fingerprint",
            props=make_props(**{
                "ro.vendor.build.version.incremental": "OEM_CUSTOM_J706F",
                "ro.vendor.build.version.release": "11",
                "ro.vendor.build.version.sdk": "31",
                "ro.vendor.build.fingerprint":
                    "Lenovo/TB-J706F/ZUI14:12/eng/release-keys",
            }),
            fstabs={"fstab.default": F2FS_INLINE},
            manifests={"manifest.xml": hidl_manifest("4.0")},
            binaries=standard_binaries("4.0"),
        )

        lineage_props = make_props(**{
            "ro.vendor.build.version.incremental": "lineage_J706F",
            "ro.vendor.build.type": "userdebug",
        })
        make_fixture(
            base, "custom_ext4", props=lineage_props,
            fstabs={"fstab.default": EXT4_INLINE},
            manifests={"manifest.xml": hidl_manifest("4.0")},
            binaries=standard_binaries("4.0"),
        )
        make_fixture(
            base, "custom_meta", props=lineage_props,
            fstabs={"fstab.default": F2FS_INLINE_METADATA},
            manifests={"manifest.xml": hidl_manifest("4.0")},
            binaries=standard_binaries("4.0"),
        )

        make_fixture(
            base, "sweet",
            props=make_props(**{
                "ro.product.vendor.device": "sweet",
                "ro.vendor.build.version.incremental": "lineage_sweet",
            }),
            fstabs={"fstab.default": F2FS_INLINE},
            manifests={"manifest.xml": hidl_manifest("4.0")},
            binaries=standard_binaries("4.0"),
        )
        make_fixture(
            base, "missing_buildprop", props=None,
            fstabs={"fstab.default": F2FS_INLINE},
            manifests={"manifest.xml": hidl_manifest("4.0")},
            binaries=standard_binaries("4.0"),
        )

        escape = make_fixture(
            base, "row_escape", props=make_props(),
            fstabs={"fstab.default": F2FS_INLINE},
            manifests={"manifest.xml": hidl_manifest("4.0")},
            binaries=standard_binaries("4.0"),
        )
        gate = escape / "bin/hw/android.hardware.gatekeeper@1.0-service-qti"
        gate.unlink()
        os.symlink(str(base / "outside_elf"), str(gate))

        make_fixture(
            base, "row_badarch", props=make_props(),
            fstabs={"fstab.default": F2FS_INLINE},
            manifests={"manifest.xml": hidl_manifest("4.0")},
            binaries={
                **standard_binaries("4.0"),
                "bin/hw/android.hardware.keymaster@4.0-service-qti": ELF_X86,
            },
        )
        make_fixture(
            base, "row_nonelf", props=make_props(),
            fstabs={"fstab.default": F2FS_INLINE},
            manifests={"manifest.xml": hidl_manifest("4.0")},
            binaries={
                **standard_binaries("4.0"),
                "bin/hw/android.hardware.keymaster@4.0-service-qti":
                    b"#!/system/bin/sh\nexit 0\n",
            },
        )
        world = make_fixture(
            base, "row_world_writable", props=make_props(),
            fstabs={"fstab.default": F2FS_INLINE},
            manifests={"manifest.xml": hidl_manifest("4.0")},
            binaries=standard_binaries("4.0"),
        )
        (world / "bin/hw/android.hardware.gatekeeper@1.0-service-qti").chmod(
            0o666)

        missing_hal = standard_binaries("4.0")
        del missing_hal["bin/hw/android.hardware.gatekeeper@1.0-service-qti"]
        make_fixture(
            base, "row_missing_hal", props=make_props(),
            fstabs={"fstab.default": F2FS_INLINE},
            manifests={"manifest.xml": hidl_manifest("4.0")},
            binaries=missing_hal,
        )
        make_fixture(
            base, "row_vfat", props=make_props(),
            fstabs={"fstab.default": VFAT},
            manifests={"manifest.xml": hidl_manifest("4.0")},
            binaries=standard_binaries("4.0"),
        )
        make_fixture(
            base, "row_emmc_only", props=make_props(),
            fstabs={"fstab.emmc": EMMC_DECOY},
            manifests={"manifest.xml": hidl_manifest("4.0")},
            binaries=standard_binaries("4.0"),
        )

    def test_host_rom_profile_harness(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self._make_fixtures(base)
            binary = base / "beta6_multirom_test"
            subprocess.run(
                ["g++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                 "-I", str(ROOT / "bootctrl"), "-x", "c++", "-",
                 "-o", str(binary)],
                input=HARNESS, text=True, check=True,
            )
            subprocess.run([str(binary), tmp], check=True)

    def test_profile_tool_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self._make_fixtures(base)
            binary = base / "j706f-profile"
            subprocess.run(
                ["g++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                 "-I", str(ROOT / "bootctrl"),
                 str(ROOT / "bootctrl/ProfileTool.cpp"),
                 "-o", str(binary)],
                check=True,
            )
            row = str(base / "row_a11")
            inspect = subprocess.run(
                [str(binary), "--inspect", row],
                capture_output=True, text=True,
            )
            self.assertEqual(inspect.returncode, 0, inspect.stderr)
            for line in (
                "profile_id=row_a11_s630601",
                "pin_mode=strict_sha256",
                "vendor_sdk=30",
                "hal_keymaster=hidl_4_0",
                "hal_gatekeeper=hidl_1_0",
                "fstab_source=fstab.default",
                "data_fs=f2fs",
                "data_mount_opts=ro,inlinecrypt,disable_roll_forward",
                "metadata_encryption=none",
                "elf_verified=1",
                "unlock_supported=1",
                "reason=",
            ):
                self.assertIn(line, inspect.stdout)

            check = subprocess.run(
                [str(binary), "--check", row],
                capture_output=True, text=True,
            )
            self.assertEqual(check.returncode, 0, check.stderr)
            self.assertNotIn("profile rejected", check.stderr)

            env = subprocess.run(
                [str(binary), "--env", row],
                capture_output=True, text=True,
            )
            self.assertEqual(env.returncode, 0, env.stderr)
            allowed = re.compile(r"^[A-Za-z0-9._/,:-]*$")
            expected_keys = {
                "PROFILE_ID", "PIN_MODE", "PIN_FILE", "DATA_FS",
                "DATA_MOUNT_OPTS", "HAL_KEYMASTER", "UNLOCK_SUPPORTED",
                "REASON",
            }
            values = {}
            for line in env.stdout.strip().splitlines():
                key, sep, value = line.partition("=")
                self.assertEqual(sep, "=")
                self.assertIn(key, expected_keys)
                self.assertRegex(value, allowed)
                values[key] = value
            self.assertEqual(set(values), expected_keys)
            self.assertEqual(values["PROFILE_ID"], "row_a11_s630601")
            self.assertEqual(values["PIN_MODE"], "strict_sha256")
            self.assertEqual(values["HAL_KEYMASTER"], "hidl_4_0")
            self.assertEqual(values["UNLOCK_SUPPORTED"], "1")

            sweet = str(base / "sweet")
            bad_inspect = subprocess.run(
                [str(binary), "--inspect", sweet],
                capture_output=True, text=True,
            )
            self.assertEqual(bad_inspect.returncode, 1)
            bad_check = subprocess.run(
                [str(binary), "--check", sweet],
                capture_output=True, text=True,
            )
            self.assertEqual(bad_check.returncode, 1)
            self.assertIn("J706F: profile rejected (", bad_check.stderr)
            bad_env = subprocess.run(
                [str(binary), "--env", sweet],
                capture_output=True, text=True,
            )
            self.assertEqual(bad_env.returncode, 1)
            self.assertIn("UNLOCK_SUPPORTED=0", bad_env.stdout)

    def test_scripts_manifest_and_build_inputs(self):
        security_path = ROOT / "recovery/root/j706f-security.sh"
        data_path = ROOT / "recovery/root/j706f-data.sh"
        for script in (security_path, data_path):
            subprocess.run(["sh", "-n", str(script)], check=True)
        security = security_path.read_text()
        data = data_path.read_text()
        for text in (security, data):
            self.assertIn("slot=$(getprop ro.boot.slot_suffix)", text)
            self.assertRegex(text, r'case "\$slot" in _a\|_b\)')
            self.assertIn('vendor_name="vendor${slot}"', text)
            self.assertIn("/dev/block/mapper/${vendor_name}", text)
            self.assertNotIn("vendor_a", text)
            self.assertIn("j706f-profile --env /vendor", text)
        self.assertIn('test -f "$PIN_FILE"', security)
        self.assertIn('sha256sum -c "$PIN_FILE"', security)
        self.assertIn("strict_sha256", security)
        self.assertIn("dynamic_elf_verified", security)
        self.assertIn("J706F: verified read-only ROW security stack", security)
        self.assertIn(
            'J706F: verified read-only security stack ($PROFILE_ID)', security)
        self.assertIn("j706f-keymaster-41", security)
        self.assertIn('km_svc=j706f-keymaster-41', security)
        self.assertIn("hidl android.hardware.keymaster@4.1::IKeymasterDevice/default registered", security)
        self.assertIn("${HAL_KEYMASTER:-hidl_4_0}", security)
        self.assertIn("case \"${DATA_FS:-}\" in", data)
        for option in ("ro,inlinecrypt,disable_roll_forward",
                       "ro,disable_roll_forward", "ro,noload"):
            self.assertIn(option, data)

        conf = (ROOT / "recovery/root/j706f-profiles.conf").read_text()
        for profile in ("row_a11_s630601", "zui14_a12", "custom_rom"):
            self.assertIn(profile, conf)
        self.assertIn("fail-closed", conf.lower())

        board = (ROOT / "BoardConfig.mk").read_text()
        self.assertRegex(board, r"TW_DEVICE_VERSION := J706F-(?:beta6-[2-9][0-9]*|v[0-9]+\.[0-9]+(?:\.[0-9]+)?)\n")
        verifier = (ROOT / "verify_source.py").read_text()
        choice_line = next(
            line for line in verifier.splitlines()
            if "parser.add_argument('--version'" in line
        )
        self.assertIn("'beta6-1'", choice_line)
        self.assertIn("'beta6-2'", choice_line)
        self.assertRegex(choice_line, r"default='(?:beta6-[2-9][0-9]*|v[0-9]+\.[0-9]+(?:\.[0-9]+)?)'")
        self.assertIn("if beta6 >= 2:", verifier)
        for token in (
            'tools += ("j706f-profile",)',
            "j706f-profiles.conf",
            "b'row_a11_s630601'",
            "b'zui14_a12'",
            "b'custom_rom'",
            "b'j706f-profile'",
        ):
            self.assertIn(token, verifier)

        android_mk = (ROOT / "bootctrl/Android.mk").read_text()
        self.assertIn("LOCAL_MODULE := j706f-profile", android_mk)
        self.assertIn("LOCAL_SRC_FILES := ProfileTool.cpp", android_mk)
        block = android_mk.split("LOCAL_MODULE := j706f-profile", 1)[1]
        block = block.split("include $(BUILD_EXECUTABLE)", 1)[0]
        self.assertIn("-Wall -Wextra -Werror -std=c++17", block)
        self.assertIn(
            "LOCAL_MODULE_PATH := $(TARGET_RECOVERY_ROOT_OUT)/system/bin",
            block)
        product = (ROOT / "twrp_J706F.mk").read_text()
        self.assertRegex(product, r"PRODUCT_PACKAGES\s*\+?=.*\bj706f-profile\b")
        self.assertIn(
            "j706f-profiles.conf:recovery/root/system/etc/j706f-profiles.conf",
            product)

        fbe = (ROOT / "bootctrl/FbeStatus.cpp").read_text()
        self.assertIn("fscrypt_v1_parser=%s", fbe)
        self.assertIn("fscrypt_v2_parser=%s", fbe)


if __name__ == "__main__":
    unittest.main()
