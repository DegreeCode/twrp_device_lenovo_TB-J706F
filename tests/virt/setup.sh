#!/system/bin/sh
# Diskless QEMU only. Use writable backing files to catch BLKROSET regressions.
exec >/dev/console 2>&1
set -eu
grep -q 'androidboot.serialno=lab' /proc/cmdline
grep -q ' /tmp tmpfs ' /proc/mounts
mkdir -p /dev/block/by-name
dd if=/dev/zero of=/tmp/boot_a bs=1M count=4
printf 'ANDROID!J706F-guest-slot-a' | dd of=/tmp/boot_a conv=notrunc
losetup /dev/block/loop0 /tmp/boot_a
ln -s /dev/block/loop0 /dev/block/by-name/boot_a
losetup /dev/block/loop2 /storage.img
blockdev --setro /dev/block/loop0
test "$(blockdev --getro /dev/block/loop0)" = 1
sha256sum /tmp/boot_a > /tmp/before
echo 'LAB READY'
