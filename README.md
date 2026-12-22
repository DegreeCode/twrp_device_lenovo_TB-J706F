# Build TWRP for the Lenovo TB-J706F

Use Bash on Linux x86-64 with Git, Android Repo, Python 3, rsync, and the Android build dependencies installed. Start in this device tree. Set the two input paths to files extracted from the Lenovo S630601 ROW firmware.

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

Copy the device configuration and prepare the kernel, DTB, recovery DTBO, and touchscreen configuration.

```bash
DEVICE="$BUILD_ROOT/device/lenovo/J706F"
mkdir -p "$DEVICE"
PATCH="$DEVICE_TREE/patches/super-size.patch"
if ! git -C bootable/recovery apply --reverse --check "$PATCH" 2>/dev/null; then
    git -C bootable/recovery apply "$PATCH" || exit 1
fi
cp -a "$DEVICE_TREE"/{AndroidProducts.mk,BoardConfig.mk,twrp_J706F.mk,recovery,bootctrl,build.py} "$DEVICE/"
python3 -B "$DEVICE/build.py" --prepare \
    --stock "$STOCK" --goodix-config "$GOODIX_CONFIG" \
    --tools "$BUILD_ROOT/system/tools/mkbootimg" --out "$BUILD_ROOT/out"
```

Build the recovery image from the source root.

```bash
cd "$BUILD_ROOT"
export ALLOW_MISSING_DEPENDENCIES=true
source build/envsetup.sh
lunch twrp_J706F-eng
m -j8 recoveryimage
```

The output is `out/target/product/J706F/recovery.img`.
