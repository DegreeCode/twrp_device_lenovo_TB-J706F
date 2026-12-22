#!/system/bin/sh
# No devices are passed through to this VM. All partitions use RAM files.
exec >/dev/console 2>&1
set -eu
grep -q 'androidboot.serialno=lab' /proc/cmdline
grep -q ' /tmp tmpfs ' /proc/mounts
mkdir -p /dev/block/by-name
ln -s /dev/block /dev/block/bootdevice
losetup /dev/block/loop2 /storage.img
i=0
for part in boot_a boot_b recovery_a recovery_b dtbo_a dtbo_b vbmeta_a vbmeta_b vbmeta_system_a vbmeta_system_b metadata userdata misc super; do
    if [ "$part" = misc ] && [ -f /omit-misc ]; then continue; fi
    if [ "$i" = 2 ]; then i=3; fi
    dev=/dev/block/loop$i
    if [ "$part" = super ]; then
        src=/super.img
    else
        src=/tmp/disk-$part
        size=65536
        case "$part" in boot_*|recovery_*) size=4194304;; esac
        printf 'ANDROID!J706F-guest-%s' "$part" > "$src"
        truncate -s "$size" "$src"
    fi
    losetup "$dev" "$src"
    ln -s "$dev" /dev/block/by-name/"$part"
    test "$(blockdev --getro "$dev")" = 0
    sha256sum "$src" >>/tmp/before
    i=$((i+1))
done
echo 'LAB READY'
