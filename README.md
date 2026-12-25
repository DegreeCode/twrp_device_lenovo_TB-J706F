# Unofficial TWRP 12.1 for Lenovo TB-J706F (`J706F-v1.1.0`)

Unofficial device tree and safety-hardened recovery stack for the **Lenovo Tab P11 Pro (`TB-J706F`, Qualcomm SM7150 / Snapdragon 730G)**, built on TWRP 12.1 and verified on **S630601 ROW (Android 11)** plus ZUI 14 / Android 12+ custom-ROM profile support.

## Architecture & Security Model

- **2-Tier Partition Protection (`ProtectJ706FPartitions` + `RecoveryPolicy.h`)**:
  - At boot, all **33 ROW partitions** are locked read-only (`BLKROSET=1` with `BLKROGET==1` readback and distinct `st_rdev` checks).
  - **19 Permanent Protected Partitions (never unlocked or wiped)**: `persist`, `ssd`, `keystore`, `frp`, `fpinfo`, `lenovocust`, `lenovoraw`, `cdt`, `ddr`, `devinfo`, `dip`, `spunvm`, `limits`, `uefivarstore`, `secdata`, `modemst1`, `modemst2`, `fsg`, `fsc`.
  - **3 Private OS State Partitions**: `userdata`, `metadata`, `misc` (isolated from `recovery.fstab`; `userdata`/`metadata` only unlockable via `ScopedWipeUnlock` inside `controlledFactoryReset` / `controlledFormatData` after fail-closed FBE key eviction).
  - **Controlled OS Writes**: Active-slot `/boot`, `/recovery`, and `/dtbo` support verified `Flash_Image` (boot/recovery header v2, DTBO `0xd7b7ab1e`) and SHA-256 + `.j706f-*` identity-bound raw backup/restore (including `/tmp` and `/sdcard` without removable media) via RAII `ScopedBlockWriteUnlock`.
- **Controlled ZIP & ADB Sideload**: Standard `update-binary` ZIPs and `adb sideload` run on `J706F` with unconditional pre/post 33-partition `BLKROSET=1` enforcement. Controlled A/B `payload.bin` OTA ZIPs are accepted only on real `J706F` devices after `CrAU` v2 envelope/hash checks and a strict `DeltaArchiveManifest` allowlist scan (OS partitions only); the inactive slot + `super` are unblocked through RAII `ScopedOtaSlotUnlock` for the updater run and relocked before the 33-partition read-only check. Lab mode remains read-only.
- **Controlled Writable Removable Storage**: `/external_sd` and `/usb-otg` are mounted `rw,nosuid,nodev` on the two allowlisted ROW host controllers so GUI backups can target microSD and USB-C OTG directly; internal `/data` and `/sdcard` remain read-only, and logical partitions stay `ro,noload`.
- **Read-Only FBE Decryption & Multi-ROM Profiles**: Hardware-backed Keymaster HIDL 4.0 / 4.1 + Gatekeeper 1.0 read-only `/data` decryption (PIN / pattern / password, `/sdcard` RO bind + MTP exposure, automatic key eviction on lock/cancel), driven by `j706f-profile` (`row_a11_s630601` strict 30-file SHA-256 pinning default, plus `zui14_a12` with strict 30-entry `j706f-zui14.sha256` vendor pinning — including ZUI 14.0.280 frozen SDK 30 vendor detection — and fail-closed `custom_rom` VINTF/UFS-fstab/ARM64-ELF verification). Android 11 legacy flat keystore blobs are preferred, with read-only `?immutable=1` fallback to Android 12+ Keystore 2.0 `persistent.sqlite` (`synthetic_password_<hex>`), including fail-closed rejection of super-encrypted `blobmetadata`. AIDL KeyMint and `metadata_encryption` profiles remain fail-closed.
- **SM7150 UFS A/B Boot Control**: Dynamic Primary + Backup GPT validation (`alt_lba - 4`), Qualcomm Type GUID swap + attribute updates preserving non-A/B factory entries, 40-byte `UFS_IOCTL_QUERY` `bBootLunEn` switching, transactional rollback, and fail-closed `populated()` + `xbl` checks.
- **Dynamic CPU Thermal Sensor (`ThermalPolicy.h`)**: Resolves live Qualcomm SM7150 TSENS CPU thermal zones (`cpu-1-*-usr`, `cpuss-*-usr`, `cpu-0-*-usr`) by sysfs `type`, ignoring the dummy `pm6150-tz` zone (`thermal_zone0`, fixed 37°C), with thread-safe `CLOCK_MONOTONIC` caching and signed base-10 rounding.
- **Korean Language Pack (`twres/languages/ko.xml`)**: Full Korean UI translation bundled with `TW_EXTRA_LANGUAGES := true` (`DroidSansFallback.ttf` Hangul glyph support), selectable from Settings → Language.

### Built-in Recovery Tools
- `j706f-fbe` (`--status`, `--check-hardware`): Storage isolation, fscrypt v1/v2 parser, and HIDL/AIDL HAL probe.
- `j706f-profile` (`--inspect`, `--check`, `--env`): Multi-ROM `/vendor` profile & VINTF/fstab/ELF verifier.
- `j706f-decrypt` / `j706f-data.sh` / `j706f-security.sh`: Read-only FBE unlock/lock session management.
- `j706f-stage`: Read-only encrypted file staging to `tmpfs` (FBE v1/v2).
- `j706f-bootctl` (`--status`, `--set-active A|B`): Live BootControl HAL, `sde`/`sda` GPT, `bBootLunEn`, and slot occupancy tool.
- `j706f-wipe` (`--check-policy`, `--dry-run-factory-reset /tmp/...`): Wipe/format policy audit and safe `/tmp` dry-run tool.

## Build Instructions

Use Bash on Linux x86-64 with Git, Android Repo, Python 3, rsync, and standard Android build dependencies. Start in this device tree and point to files extracted from the Lenovo S630601 ROW firmware.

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

Apply the recovery patch, sync the device tree, and prepare stock kernel/DTB/DTBO/Goodix blobs:

```bash
DEVICE="$BUILD_ROOT/device/lenovo/J706F"
mkdir -p "$DEVICE"
PATCH="$DEVICE_TREE/patches/super-size.patch"
if ! git -C "$BUILD_ROOT/bootable/recovery" apply --reverse --check "$PATCH" 2>/dev/null; then
    git -C "$BUILD_ROOT/bootable/recovery" apply "$PATCH" || exit 1
fi
rsync -a --delete --exclude='.git/' --exclude='prebuilt/' --exclude='__pycache__/' \
    "$DEVICE_TREE/" "$DEVICE/"
python3 -B "$DEVICE/build.py" --prepare \
    --stock "$STOCK" --goodix-config "$GOODIX_CONFIG" \
    --tools "$BUILD_ROOT/system/tools/mkbootimg" --out "$BUILD_ROOT/out"
```

Build and verify the `v1.1.0` recovery image:

```bash
cd "$BUILD_ROOT"
export ALLOW_MISSING_DEPENDENCIES=true
source build/envsetup.sh
lunch twrp_J706F-eng
mka recoveryimage

# Host unit tests and image verifier
cd "$DEVICE_TREE"
python3 -m unittest discover -v tests
python3 verify_source.py --version v1.1.0 \
    --stock "$STOCK" \
    --image "$BUILD_ROOT/out/target/product/J706F/recovery.img" \
    --tools /path/to/avb-and-mkbootimg-tools
```

The output image is `out/target/product/J706F/recovery.img`.

## Known Limitations

- **Removable Hardware Unverified**: Writable `/external_sd` and `/usb-otg` mount policy is implemented and host-verified; physical microSD hotplug, USB-C OTG host mode, and Lenovo stylus pen input still require validation on physical accessories (RAM-backed media fixtures passed in QEMU).
- **A/B `payload.bin` OTA & Slot B**: Controlled A/B `payload.bin` OTA installation is implemented and host-verified (strict manifest allowlist, inactive-slot + `super` scoped unlock, post-install 33-partition relock), but real-device flashing and live slot B switching remain pending until slot B is populated (`J706F: target slot not populated`). Lab mode keeps OTA installation disabled.
- **KeyMint AIDL / Metadata Encryption**: Profiles detecting KeyMint AIDL or `metadata_encryption` still fail closed cleanly rather than attempting unverified decryption.

## Emergency Recovery Guide

1. **Prefer Temporary RAM Boot First**: Always test new builds without modifying the stock recovery partition:
   ```bash
   fastboot boot out/target/product/J706F/recovery.img
   ```
2. **Restore Stock `boot_a` / `dtbo_a` / `recovery_a` via Fastboot**:
   Keep verified copies of your stock `boot_a.img`, `dtbo_a.img`, and `recovery_a.img`. If the OS fails to boot after a modification, enter bootloader (`Volume Down + Power` or `adb reboot bootloader`) and reflash the verified stock image:
   ```bash
   fastboot flash boot_a boot_a.img
   fastboot flash dtbo_a dtbo_a.img
   fastboot flash recovery_a recovery_a.img
   fastboot reboot
   ```
3. **Never Flash or Erase Permanent Protected Partitions**: Never use `fastboot erase`/`flash` on `persist`, `ssd`, `keystore`, `modemst1`, `modemst2`, `fsg`, `fsc`, `devinfo`, `lenovocust`, or `lenovoraw`. Doing so permanently destroys Widevine L1 DRM keys, calibration, or baseband identity.
4. **Hard Brick Fallback**: If bootloader (`abl`) or XBL (`sdb`/`sdc`) is ever damaged outside TWRP, recover via Qualcomm EDL (9008) with the official S630601 ROW QFIL package while preserving factory partitions.

## License & Disclaimer

- **Device Tree (`LICENSE`)**: Original device tree files, helper utilities (`bootctrl/`, `tools/`, `tests/`, `build.py`, `verify_source.py`, and scripts) are licensed under the **Apache License 2.0** (see [LICENSE](LICENSE)).
- **TWRP Recovery Patch (`patches/super-size.patch`)**: Modifies upstream TWRP (`bootable/recovery`) and is distributed under the upstream **GNU General Public License v3.0 (GPL-3.0)** alongside the [TWRP 12.1 manifest](https://github.com/minimal-manifest-twrp/platform_manifest_twrp_aosp).
- **Stock Firmware Components**: This repository contains **no** proprietary Lenovo/Qualcomm binaries. At build time, `build.py --prepare` extracts the stock Linux kernel (GPL-2.0; official `TB-J706F` kernel source packages are published on Lenovo Support), DTB/DTBO, and Goodix touch configuration from the user's own S630601 ROW firmware.
- **Disclaimer**: This is an **unofficial** community port and is not affiliated with or endorsed by Lenovo or TeamWin. It is provided **"AS IS"** without warranty of any kind—use at your own risk and always back up your stock partitions first.
