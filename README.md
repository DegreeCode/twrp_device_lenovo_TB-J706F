# Unofficial TWRP 12.1 for Lenovo Tab P11 Pro (`TB-J706F`)

Unofficial TWRP 12.1 device tree for the **Lenovo Tab P11 Pro Wi-Fi** (`TB-J706F`, Qualcomm Snapdragon 730G), release `J706F-v1.1.8`. Includes live CPU temperature reporting and Korean UI support (**Settings → Language**).

## Hardware Specifications

| Component | Specification |
| --- | --- |
| SoC | Qualcomm Snapdragon 730G (`SM7150`) |
| Display | 11.5" 2560 × 1600 OLED, Goodix touchscreen |
| Storage | 128 GiB UFS 2.1 (A/B dynamic `super`, F2FS `/data`, microSD, USB-C OTG) |
| Stock Firmware Reference | Lenovo `TB-J706F_S630601_230828_ROW_SVC` (Android 11) |

## Safety & Partition Protection

- **Read-only partition locks:** Locks 33 stock partitions with `BLKROSET=1` before startup argument parsing. The [19 permanently protected factory partitions](SECURITY.md#security-model--safety-invariants) (`persist`, `ssd`, `keystore`, `modemst1/2`, `fsg`, `fsc`, `devinfo`, `lenovocust`, `lenovoraw`, etc.) remain locked throughout all recovery operations. `/misc` stays read-only with zero BCB writes on normal startup.
- **Controlled flashing & A/B OTA:** Verified image flashing targets only active-slot `boot`, `recovery`, and `dtbo`. A/B `payload.bin` ZIP/ADB sideload updates verify hashes and an OS-only partition manifest before temporarily unlocking only inactive-slot targets (and `super` only when logical partitions are updated).
- **Read-only FBE & safe wipes:** File-based encryption (FBE) sessions mount `/data` read-only and expose `/sdcard` read-only over MTP. Format Data evicts keys before formatting; Factory Reset fails closed when `/data/unencrypted` is present to avoid breaking encrypted `/data/media`.
- **Removable storage & built-in tools:** microSD (`/external_sd`) and USB-C OTG (`/usb-otg`) mount with `rw,nosuid,nodev`. Diagnostic helpers (`j706f-fbe`, `j706f-profile`, `j706f-bootctl`, `j706f-wipe --check-policy`) inspect slot state, FBE status, and `BLKROGET` lock integrity.

## Quick Test & Emergency Recovery

1. **Always test with a temporary RAM boot first:**
   ```bash
   fastboot boot out/target/product/J706F/recovery.img
   ```
2. **Restore stock images if needed:** Enter fastboot (`Volume Down + Power` or `adb reboot bootloader`), check `fastboot getvar current-slot`, and flash verified stock `boot_<slot>.img`, `dtbo_<slot>.img`, and `recovery_<slot>.img` for that slot only.
3. **Never flash or erase any [permanently protected partition](SECURITY.md#security-model--safety-invariants).** If bootloader access is lost, recover with Qualcomm EDL (9008) using the official S630601 ROW QFIL package while preserving factory partitions.

## Build Instructions

### Prerequisites

Linux x86-64 host with Git, `repo`, Python 3.11+, `rsync`, standard Android build tools, C++17 compiler, `binutils`, and `zlib`/`OpenSSL` headers. Extract stock `recovery.img` and `vendor/firmware/goodix_cfg_group.bin` from Lenovo S630601 ROW firmware.

```bash
DEVICE_TREE="$PWD"
STOCK="/path/to/stock/recovery.img"
GOODIX_CONFIG="/path/to/vendor/firmware/goodix_cfg_group.bin"
BUILD_ROOT="$HOME/twrp-12.1"

# 1. Sync minimal TWRP 12.1 tree
mkdir -p "$BUILD_ROOT" && cd "$BUILD_ROOT"
repo init -u https://github.com/minimal-manifest-twrp/platform_manifest_twrp_aosp.git \
    -b twrp-12.1 --depth=1 --no-clone-bundle
repo sync -c -j8 --no-tags --no-clone-bundle

# 2. Apply recovery/update_engine patches and prepare device prebuilts
DEVICE="$BUILD_ROOT/device/lenovo/J706F"
mkdir -p "$DEVICE"
for pair in "bootable/recovery:super-size.patch" "system/update_engine:update-engine.patch"; do
    repo_dir="${pair%%:*}"; patch_file="$DEVICE_TREE/patches/${pair##*:}"
    git -C "$BUILD_ROOT/$repo_dir" apply --reverse --check "$patch_file" 2>/dev/null \
        || git -C "$BUILD_ROOT/$repo_dir" apply "$patch_file"
done
rsync -a --delete --exclude='.git/' --exclude='prebuilt/' --exclude='__pycache__/' \
    "$DEVICE_TREE/" "$DEVICE/"
python3 -B "$DEVICE/build.py" --prepare \
    --stock "$STOCK" --goodix-config "$GOODIX_CONFIG" \
    --tools "$BUILD_ROOT/system/tools/mkbootimg" --out "$BUILD_ROOT/out"

# 3. Build recovery image
export ALLOW_MISSING_DEPENDENCIES=true
export BUILD_USERNAME=builder BUILD_HOSTNAME=j706f
source build/envsetup.sh
lunch twrp_J706F-eng
mka recoveryimage
```

### Host Tests & Image Verification

Keep device-specific `prebuilt/j706f-rtc` calibration out of distributable builds.

```bash
cd "$DEVICE"
python3 -m unittest discover -v tests
python3 verify_source.py --version v1.1.8 \
    --stock "$STOCK" \
    --image "$BUILD_ROOT/out/target/product/J706F/recovery.img" \
    --tools /path/to/avb-and-mkbootimg-tools
```

## Known Limitations

- KeyMint AIDL and `metadata_encryption` FBE decryption are not supported (recovery refuses decryption rather than modifying userdata).
- Physical microSD hotplug, USB-C OTG GUI backups, stylus input, and interrupted A/B OTA fallback still require additional live hardware validation.
- Non-OTA `update-binary` add-on ZIPs (such as initial GApps) cannot write to read-only `super` inside TWRP; use Lineage Recovery for initial GApps installation.

## License & Disclaimer

- Device tree, helpers, `patches/adbd.patch`, and `patches/update-engine.patch`: [Apache License 2.0](LICENSE).
- `patches/super-size.patch` and Korean translation (`recovery/root/twres/languages/ko.xml`): [GPL-3.0](LICENSE.GPL-3.0). Upstream TeamWin references are listed in [NOTICE](NOTICE).
- **Source-only distribution:** Contains no proprietary Lenovo or Qualcomm firmware blobs.
- Unofficial community port with no affiliation to Lenovo or TeamWin; provided as-is without warranty.
