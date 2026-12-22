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
# The FUSE daemon may hold the CLI output pipe open for its lifetime.
# Check the actual volume first, unmount it, then require a clean CLI exit.
timeout 120 twrp mount /external_sd &
client=$!
for i in $(seq 1 45); do
    if grep -q "^/dev/block/loop2 /external_sd $fs rw," /proc/mounts; then break; fi
    sleep 1
done
grep "^/dev/block/loop2 /external_sd $fs rw," /proc/mounts
test "$(cat /sys/class/block/loop2/loop/backing_file)" = /storage.img
(cd "$base"; sha256sum -c boot.emmc.win.sha2)
cmp "$base/boot.emmc.win" "$target"
sync
umount /external_sd
wait "$client"
if grep -q ' /external_sd ' /proc/mounts; then exit 1; fi
echo 'PASS remounted medium and verified backup'
