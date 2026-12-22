# Simulate removal and reinsertion of the QEMU-only removable disk.
test "$(getprop ro.boot.serialno)" = lab
test "$(cat /sys/class/block/loop2/loop/backing_file)" = /storage.img
sync
timeout 30 twrp unmount /external_sd
if grep -q ' /external_sd ' /proc/mounts; then exit 1; fi
losetup -d /dev/block/loop2
test "$(blockdev --getsize64 /dev/block/loop2)" = 0
timeout 20 twrp mount /external_sd >/tmp/absent 2>&1 || true
if grep -q ' /external_sd ' /proc/mounts; then exit 1; fi
test ! -e "$base/boot.emmc.win"
echo 'PASS detached medium unavailable'
losetup /dev/block/loop2 /storage.img
test "$(cat /sys/class/block/loop2/loop/backing_file)" = /storage.img
timeout 30 twrp mount /external_sd
grep "^/dev/block/loop2 /external_sd $fs " /proc/mounts
(cd "$base"; sha256sum -c boot.emmc.win.sha2)
cmp "$base/boot.emmc.win" "$target"
echo 'PASS remounted medium and verified backup'
