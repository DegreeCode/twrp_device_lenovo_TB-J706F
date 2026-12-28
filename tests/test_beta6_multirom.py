"""Host tests for Beta 6-2 multi-firmware / ROM security profile support."""

from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from test_helpers import (
    F2FS_INLINE, F2FS_INLINE_METADATA, KEYMINT_AIDL_MANIFEST, compile_cpp,
    create_rom_vendor, get_cached_profile_tool, hidl_manifest, make_elf,
    standard_binaries,
)

ROW_INCREMENTAL = "TB-J706F_USR_S630601_2308281216_Q00067_ROW"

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
        check(r.data_mount_opts == "ro,inlinecrypt,nodiscard,background_gc=off",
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
        check(r.data_mount_opts == "ro,inlinecrypt,nodiscard,background_gc=off",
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

    // 3a. Custom ROM with ext4 and HIDL Keymaster 4.0.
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
        const RomProfileResult other_device = detectRomProfile(base + "/other_device", etc);
        check(other_device.profile_id == "unknown", "other_device unknown");
        check(other_device.pin_mode == "denied", "other_device denied pin");
        check(other_device.vendor_device == "other_device", "other_device device reported");
        expectRejected(other_device, "unexpected_vendor_device", "other_device rejected");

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
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        base = cls.base = Path(directory.name)
        etc = base / "etc"
        etc.mkdir()
        (etc / "j706f-row.sha256").write_text("dummy\n")
        etc_zui = base / "etc_zui"
        etc_zui.mkdir()
        (etc_zui / "j706f-zui14.sha256").write_text("dummy\n")

        (base / "outside_elf").write_bytes(make_elf())

        create_rom_vendor(
            base, "row_a11", props=make_props(),
            fstabs={
                "fstab.default": F2FS_INLINE,
                "fstab.qcom": F2FS_INLINE,
                "fstab.emmc": EMMC_DECOY,
            },
            binaries={
                **standard_binaries("4.0"),
                "bin/hw/android.hardware.keymaster@4.1-service-qti": make_elf(),
            },
        )

        create_rom_vendor(
            base, "zui_aidl",
            props=make_props(**{
                "ro.vendor.build.version.incremental":
                    "14.0.280_230626",
                "ro.vendor.build.version.release": "12",
                "ro.vendor.build.version.sdk": "31",
            }),
            manifests={"manifest.xml": KEYMINT_AIDL_MANIFEST},
        )

        zui_props = make_props(**{
            "ro.vendor.build.version.incremental":
                "14.0.280_230626",
            "ro.vendor.build.version.release": "12",
            "ro.vendor.build.version.sdk": "32",
        })
        create_rom_vendor(
            base, "zui_hidl40", props=zui_props,
            manifests={"manifest/platform.xml": hidl_manifest("4.0")},
        )

        create_rom_vendor(
            base, "zui_hidl41", props=zui_props, km_version="4.1",
            manifests={"manifest/platform.xml": hidl_manifest("4.1")},
        )

        create_rom_vendor(
            base, "zui_fingerprint",
            props=make_props(**{
                "ro.vendor.build.version.incremental": "OEM_CUSTOM_J706F",
                "ro.vendor.build.version.release": "11",
                "ro.vendor.build.version.sdk": "31",
                "ro.vendor.build.fingerprint":
                    "Lenovo/TB-J706F/ZUI14:12/eng/release-keys",
            }),
        )

        custom_props = make_props(**{
            "ro.vendor.build.version.incremental": "custom_J706F",
            "ro.vendor.build.type": "userdebug",
        })
        create_rom_vendor(
            base, "custom_ext4", props=custom_props,
            fstabs={"fstab.default": EXT4_INLINE},
        )
        create_rom_vendor(
            base, "custom_meta", props=custom_props,
            fstabs={"fstab.default": F2FS_INLINE_METADATA},
        )

        create_rom_vendor(
            base, "other_device",
            props=make_props(**{
                "ro.product.vendor.device": "other_device",
                "ro.vendor.build.version.incremental": "custom_other",
            }),
        )
        create_rom_vendor(
            base, "missing_buildprop", props=None,
        )

        escape = create_rom_vendor(
            base, "row_escape", props=make_props(),
        )
        gate = escape / "bin/hw/android.hardware.gatekeeper@1.0-service-qti"
        gate.unlink()
        gate.symlink_to(base / "outside_elf")

        create_rom_vendor(
            base, "row_badarch", props=make_props(),
            binaries={
                **standard_binaries("4.0"),
                "bin/hw/android.hardware.keymaster@4.0-service-qti": make_elf(machine=0x3E),
            },
        )
        create_rom_vendor(
            base, "row_nonelf", props=make_props(),
            binaries={
                **standard_binaries("4.0"),
                "bin/hw/android.hardware.keymaster@4.0-service-qti":
                    b"#!/system/bin/sh\nexit 0\n",
            },
        )
        world = create_rom_vendor(
            base, "row_world_writable", props=make_props(),
        )
        (world / "bin/hw/android.hardware.gatekeeper@1.0-service-qti").chmod(
            0o666)

        missing_hal = standard_binaries("4.0")
        del missing_hal["bin/hw/android.hardware.gatekeeper@1.0-service-qti"]
        create_rom_vendor(
            base, "row_missing_hal", props=make_props(),
            binaries=missing_hal,
        )
        create_rom_vendor(
            base, "row_vfat", props=make_props(),
            fstabs={"fstab.default": VFAT},
        )
        create_rom_vendor(
            base, "row_emmc_only", props=make_props(),
            fstabs={"fstab.emmc": EMMC_DECOY},
        )

    def test_host_rom_profile_harness(self):
        binary = self.base / "beta6_multirom_test"
        compile_cpp(HARNESS, binary)
        subprocess.run([binary, self.base], check=True)

    def test_profile_tool_cli(self):
        base = self.base
        binary = get_cached_profile_tool()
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
            "data_mount_opts=ro,inlinecrypt,nodiscard,background_gc=off",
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
            if key == "DATA_MOUNT_OPTS":
                self.assertEqual(value, "ro,inlinecrypt,nodiscard,background_gc=off")
            else:
                self.assertRegex(value, allowed)
            values[key] = value
        self.assertEqual(set(values), expected_keys)
        self.assertEqual(values["PROFILE_ID"], "row_a11_s630601")
        self.assertEqual(values["PIN_MODE"], "strict_sha256")
        self.assertEqual(values["HAL_KEYMASTER"], "hidl_4_0")
        self.assertEqual(values["UNLOCK_SUPPORTED"], "1")

        other_device = str(base / "other_device")
        bad_inspect = subprocess.run(
            [str(binary), "--inspect", other_device],
            capture_output=True, text=True,
        )
        self.assertEqual(bad_inspect.returncode, 1)
        bad_check = subprocess.run(
            [str(binary), "--check", other_device],
            capture_output=True, text=True,
        )
        self.assertEqual(bad_check.returncode, 1)
        self.assertIn("J706F: profile rejected (", bad_check.stderr)
        bad_env = subprocess.run(
            [str(binary), "--env", other_device],
            capture_output=True, text=True,
        )
        self.assertEqual(bad_env.returncode, 1)
        self.assertIn("UNLOCK_SUPPORTED=0", bad_env.stdout)


class VintfProfileTest(unittest.TestCase):
    """Exercise the same --check path used for the offline vendor probe."""

    def check_profile(self, km, gk, *, reason="", version="4.0",
                      fragment="", missing=None, fstab=F2FS_INLINE):
        manifest = f"""<manifest version="1.0" type="device">
          <hal format="hidl">
            <name>android.hardware.keymaster</name>
            <transport>hwbinder</transport>{km}
          </hal>
          <hal format="hidl">
            <name>android.hardware.gatekeeper</name>
            <transport>hwbinder</transport>{gk}
          </hal>
        </manifest>"""
        manifests = {"manifest.xml": manifest}
        if fragment:
            manifests["manifest/extra.xml"] = fragment
        binaries = standard_binaries(version)
        if missing:
            del binaries[missing]
        with tempfile.TemporaryDirectory() as tmp:
            vendor = create_rom_vendor(
                Path(tmp), "vendor", manifests=manifests, binaries=binaries,
                fstabs={"fstab.qcom": fstab}, props=make_props(**{
                    "ro.vendor.build.version.incremental": "custom_J706F",
                    "ro.vendor.build.version.sdk": "37",
                    "ro.vendor.build.version.release": "17",
                }))
            result = subprocess.run([get_cached_profile_tool(), "--check", vendor],
                                    capture_output=True, text=True)
        fields = dict(line.split("=", 1) for line in result.stdout.splitlines())
        self.assertEqual(result.returncode, int(bool(reason)), result.stdout)
        self.assertEqual(fields["reason"], reason)
        self.assertEqual(fields["profile_id"], "custom_rom")
        self.assertEqual(fields["unlock_supported"], "0" if reason else "1")
        if not reason:
            self.assertEqual(fields["hal_keymaster"], "hidl_" + version.replace(".", "_"))
            self.assertEqual(fields["hal_gatekeeper"], "hidl_1_0")
            self.assertEqual(fields["elf_verified"], "1")
        elif reason.endswith("_hal_unknown"):
            self.assertEqual(fields["elf_verified"], "0")
        return fields

    KM = "<fqname>@4.0::IKeymasterDevice/default</fqname>"
    GK = "<fqname>@1.0::IGatekeeper/default</fqname>"

    def test_sdk37_fqname_and_mixed_declarations(self):
        for version in ("4.0", "4.1"):
            km = self.KM.replace("4.0", version)
            legacy_km = (f"<version>{version}</version><interface>"
                         "<name>IKeymasterDevice</name><instance>default</instance></interface>")
            legacy_gk = ("<version>1.0</version><interface>"
                         "<name>IGatekeeper</name><instance>default</instance></interface>")
            for left, right in ((km, self.GK), (legacy_km + km, self.GK),
                                (km, legacy_gk + self.GK), (legacy_km + km, legacy_gk + self.GK),
                                (f"<version>{version}</version>", "<version>1.0</version>"),
                                (f"<version>{version}</version>" + km, self.GK)):
                with self.subTest(km=left, gk=right):
                    self.check_profile(left, right, version=version)

    def test_wrong_interface_instance_or_version(self):
        for fq, interface, version, reason in (
                (self.KM, "IKeymasterDevice", "4.0", "keymaster_hal_unknown"),
                (self.GK, "IGatekeeper", "1.0", "gatekeeper_hal_unknown")):
            ver = f"<version>{version}</version>"
            legacy = (f"{ver}<interface><name>{interface}</name>"
                      "<instance>default</instance></interface>")
            for bad in (fq.replace(interface, "IWrong"), fq.replace("default", "other"),
                        fq.replace("default", "default/extra"), fq.replace("@", ""),
                        fq.replace(version, "4.2"), ver + fq.replace("default", "other"),
                        ver + fq.replace(interface, "IWrong"), "<version>4.1</version>" + fq,
                        ver + "<fqname/>", ver + "<interface/>",
                        ver + "<instance>other</instance>",
                        legacy.replace(interface, "IWrong"), legacy.replace("default", "other"),
                        legacy.replace("default", "other") + fq):
                with self.subTest(hal=fq, bad=bad):
                    self.check_profile(bad if fq == self.KM else self.KM,
                                       bad if fq == self.GK else self.GK, reason=reason)

    def test_conflicting_fragment_cannot_be_masked(self):
        self.check_profile(self.KM, self.GK, fragment=hidl_manifest("4.1"),
                           reason="keymaster_hal_unknown")

    def test_unknown_hal_is_distinct_from_missing_elf(self):
        fields = self.check_profile("<!-- " + self.KM + " -->", "",
                                    reason="keymaster_hal_unknown")
        self.assertEqual(fields["elf_verified"], "0")
        for name in standard_binaries():
            with self.subTest(missing=name):
                fields = self.check_profile(self.KM, self.GK, missing=name,
                                            reason="hal_elf_verification_failed")
                self.assertEqual(fields["elf_verified"], "0")

    def test_fqname_does_not_override_unsupported_encryption(self):
        self.check_profile(self.KM, self.GK, fragment=KEYMINT_AIDL_MANIFEST,
                           reason="keymint_aidl_not_yet_supported")
        self.check_profile(self.KM, self.GK, fstab=F2FS_INLINE_METADATA,
                           reason="metadata_encryption_not_yet_supported")


if __name__ == "__main__":
    unittest.main()
