# Unofficial TWRP 12.1 for Lenovo TB-J706F (`J706F-v1.1.8`)

This unofficial TWRP 12.1 device tree targets the **Lenovo Tab P11 Pro (TB-J706F, Snapdragon 730G)**. Earlier device testing used S630601 ROW (Android 11). The recovery includes live CPU temperature reporting and a Korean UI under **Settings → Language**.

## Partition maps

TWRP reads `/etc/twrp.fstab` for the UI, backup and removable media.
Android's A/B installer reads the five-column `/etc/recovery.fstab` to
resolve the shared `/misc` path. This entry has no slot suffix and stays
read-only. The UI has no entry for it. Both maps exclude userdata,
metadata and factory partitions.

## Safety model

- **Partition protection.** Recovery locks 33 ROW partitions read-only before parsing startup arguments. It reads the bootloader control block (BCB) in `/misc` without writing or clearing it. The [19 permanently protected partitions](SECURITY.md#security-model--safety-invariants) stay locked throughout recovery operations. Slot switching requires a populated target.
- **Images and backups.** Verified image flashing targets only active-slot `boot`, `recovery`, and `dtbo`. Raw restores check the device profile, slot, partition, size, and SHA-256 digest. Use removable media for backups or `/tmp` for temporary copies. Decrypted `/sdcard` is a **read-only restore source**.
- **Storage.** Allowlisted microSD (`/external_sd`) and USB-C OTG (`/usb-otg`) hosts mount with `rw,nosuid,nodev`. Logical partitions mount with `ro,noload`. File-based encryption (FBE) sessions mount `/data` read-only and expose `/sdcard` read-only over MTP.
- **Wipes.** Format Data locks `/data` and evicts keys before formatting, while Factory Reset fails closed when `/data/unencrypted` is present to avoid deleting the FBE keys needed to read encrypted `/data/media`.
- **ZIP and ADB sideload.** Recovery checks partition protection before and after installation. A/B `payload.bin` updates require a verified envelope, hashes, and an OS-only partition manifest. Recovery temporarily unlocks only the requested inactive-slot targets and unlocks `super` only when the manifest includes logical partitions. Lab mode blocks OTA installation.
- **Vendor verification.** S630601 ROW uses 30 SHA-256 pins. Strict ZUI 14 SHA-256 pinning applies only to `14.0.280_230626` with Keymaster 4.0 and `j706f-zui14.sha256` present. The recovery also supports Keymaster HIDL 4.1 and read-only Android 12+ Keystore 2.0 lookups.

## Built-in Recovery Tools

- `j706f-fbe` (`--status`, `--check-hardware`) checks storage isolation, fscrypt policies, and security HALs.
- `j706f-profile` (`--inspect`, `--check`, `--env`) identifies and verifies the installed vendor profile.
- `j706f-decrypt`, `j706f-data.sh`, and `j706f-security.sh` manage read-only FBE sessions.
- `j706f-bootctl` (`--status`, `--set-active A|B`) checks slot occupancy and controls the active slot.
- `j706f-wipe --check-policy` is read-only. It checks all 33 block locks with `BLKROGET` and fails if any is missing. It never issues `BLKROSET`.
- `j706f-wipe --dry-run-factory-reset /tmp/...` **deletes non-`media` entries** inside the supplied scratch directory. Use a disposable directory under `/tmp/`.

## Build Instructions

Use Bash on Linux x86-64 with Git, Android Repo, Python 3.11+, rsync, and standard Android build dependencies. Host tests also need a C++17 compiler, binutils, and the zlib and OpenSSL development headers. Start in this device tree and point to files extracted from the Lenovo S630601 ROW firmware.

```bash
DEVICE_TREE="$PWD"
STOCK="/absolute/path/to/recovery.img"
GOODIX_CONFIG="/absolute/path/to/vendor/firmware/goodix_cfg_group.bin"
BUILD_ROOT="$HOME/twrp-12.1"

mkdir -p "$BUILD_ROOT"
cd "$BUILD_ROOT"
repo init -u https://github.com/minimal-manifest-twrp/platform_manifest_twrp_aosp.git \
    -b twrp-12.1 --depth=1 --no-clone-bundle
repo sync -c -j8 --no-tags --no-clone-bundle
```

Use a fresh build tree with the TeamWin revisions listed in [NOTICE](NOTICE). Apply `super-size.patch` and `update-engine.patch` below, then sync the device tree. Running `build.py --prepare` from the synced copy at `device/lenovo/J706F` applies the third patch, `patches/adbd.patch`, to `packages/modules/adb`. It also extracts the kernel, DTB and recovery DTBO and copies the verified Goodix configuration into the local `prebuilt/` directory.

```bash
DEVICE="$BUILD_ROOT/device/lenovo/J706F"
mkdir -p "$DEVICE"
PATCH="$DEVICE_TREE/patches/super-size.patch"
if ! git -C "$BUILD_ROOT/bootable/recovery" apply --reverse --check "$PATCH" 2>/dev/null; then
    git -C "$BUILD_ROOT/bootable/recovery" apply "$PATCH" || exit 1
fi
PATCH="$DEVICE_TREE/patches/update-engine.patch"
if ! git -C "$BUILD_ROOT/system/update_engine" apply --reverse --check "$PATCH" 2>/dev/null; then
    git -C "$BUILD_ROOT/system/update_engine" apply "$PATCH" || exit 1
fi
rsync -a --delete --exclude='.git/' --exclude='prebuilt/' --exclude='__pycache__/' \
    "$DEVICE_TREE/" "$DEVICE/"
python3 -B "$DEVICE/build.py" --prepare \
    --stock "$STOCK" --goodix-config "$GOODIX_CONFIG" \
    --tools "$BUILD_ROOT/system/tools/mkbootimg" --out "$BUILD_ROOT/out"
```

Build and verify the `v1.1.8` recovery image with generic build properties. Keep `prebuilt/j706f-rtc` out of public builds. For a private build, `--allow-local-rtc` permits only a calibration matching that local file. Pass the verifier a tools directory containing both `avbtool.py` and `unpack_bootimg.py`.

```bash
cd "$BUILD_ROOT"
export ALLOW_MISSING_DEPENDENCIES=true
export BUILD_USERNAME=builder BUILD_HOSTNAME=j706f
source build/envsetup.sh
lunch twrp_J706F-eng
mka recoveryimage

# Host unit tests and image verifier
cd "$DEVICE"
python3 -m unittest discover -v tests
python3 verify_source.py --version v1.1.8 \
    --stock "$STOCK" \
    --image "$BUILD_ROOT/out/target/product/J706F/recovery.img" \
    --tools /path/to/avb-and-mkbootimg-tools
```

The output image is `out/target/product/J706F/recovery.img`.

Standalone host tests report the two checks that need upstream sources as
skipped. Set `TWRP_EN_XML` to the matching TeamWin English XML to check
translation keys and placeholders independently. In a synced tree at
`device/lenovo/J706F`, the tests use `bootable/recovery` for the English
XML and the patched `install/get_args.cpp`. Missing configured files fail
the corresponding test.

## Known Limitations

- Physical microSD hotplug, USB-C OTG backups, and Lenovo stylus input still need hardware testing.
- `v1.1.8` prevents the startup `/misc` write in code. Host tests cover the guards. Zero BCB writes and a direct reboot to Android after a RAM boot still need live verification on both slots. An existing BCB request remains in place.
- The six-image OTA profile, interrupted updates and automatic bootloader fallback still need hardware testing.
- ZUI 14 and Android 12+ custom ROM FBE need live validation. Recovery refuses decryption for KeyMint AIDL and `metadata_encryption` profiles.
- Flashed-recovery and destructive end-to-end checks remain open. See [TODO.md](TODO.md) for the validation plan.

## Emergency Recovery Guide

1. **Try a temporary RAM boot first.** From the build root, test recovery without flashing it.

   ```bash
   fastboot boot out/target/product/J706F/recovery.img
   ```

2. **Identify the active slot before restoring stock images.** Enter the bootloader with Volume Down + Power or `adb reboot bootloader`. Run `fastboot getvar current-slot`. Stop if the result is unclear. Use verified stock images for the installed firmware and that slot, named with the matching suffix (for example, `boot_a.img` or `boot_b.img`).

   ```bash
   read -r -p "Active slot reported by fastboot (a or b): " slot
   case "$slot" in
     a|b)
       fastboot flash "boot_${slot}" "boot_${slot}.img" &&
       fastboot flash "dtbo_${slot}" "dtbo_${slot}.img" &&
       fastboot flash "recovery_${slot}" "recovery_${slot}.img" &&
       fastboot reboot
       ;;
     *) echo "Unknown slot. No images flashed." >&2 ;;
   esac
   ```

3. **Never flash or erase the [permanently protected partitions](SECURITY.md#security-model--safety-invariants).** Doing so can destroy calibration data, baseband identity, or Widevine L1 keys.
4. **If bootloader damage prevents fastboot access**, use Qualcomm EDL (9008) with the official S630601 ROW QFIL package and preserve all factory partitions.

## License & Disclaimer

The original device tree and helpers, `patches/adbd.patch` and `patches/update-engine.patch` are licensed under the [Apache License 2.0](LICENSE) (Apache-2.0). The recovery patch `patches/super-size.patch` and Korean translation `recovery/root/twres/languages/ko.xml` are licensed under the [GNU General Public License v3.0](LICENSE.GPL-3.0) (GPL-3.0). [NOTICE](NOTICE) lists the TeamWin projects, branches and base commits.

**Source-only distribution.** This repository contains no proprietary Lenovo or Qualcomm firmware binaries and no prebuilt kernel, DTB or DTBO blobs. Supply your own S630601 ROW firmware and keep extracted files, calibration data and built images local.

This unofficial community port has no affiliation with or endorsement from Lenovo or TeamWin. It comes without warranty. Use it at your own risk and back up your stock partitions first.
