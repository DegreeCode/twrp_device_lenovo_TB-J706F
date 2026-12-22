#!/system/bin/sh
# The only writable disk is the initramfs copy of the generated volume.
set -eu
test "$(getprop ro.boot.j706f_lab)" = 1
grep -q ' /tmp tmpfs ' /proc/mounts
test "$(cat /sys/class/block/loop2/loop/backing_file)" = /storage.img
test "$(blockdev --getsize64 /dev/block/loop2)" = 83886080
timeout 30 twrp mount /external_sd
grep -q '^/dev/block/loop2 /external_sd vfat rw,' /proc/mounts
timeout 60 twrp backup BR removable
base=/external_sd/TWRP/BACKUPS/lab/removable
test ! -e "$base/.j706f-incomplete"
test -s "$base/.j706f-boot"
slot=$(getprop ro.boot.slot_suffix)
for p in boot recovery; do
    (cd "$base"; sha256sum -c "$p.emmc.win.sha2")
    cmp "$base/$p.emmc.win" "/tmp/disk-$p$slot"
done
mkdir -m 700 /tmp/j706f-lab
target=/tmp/j706f-lab/boot.img
truncate -s 4194304 "$target"
timeout 60 twrp restore "$base" B
cmp "$target" "/tmp/disk-boot$slot"
grep 'RESTORE COMPLETED' /tmp/recovery.log
echo 'PASS FAT32 external backup and RAM restore'
