#!/system/bin/sh
# Only the disposable guest maps boot_a through a device mapper error target.
set -eu
grep -q 'androidboot.serialno=lab' /proc/cmdline
test "$(getprop ro.boot.slot_suffix)" = _a
target=$(readlink -f /dev/block/by-name/boot_a)
test "$(cat /sys/class/block/${target##*/}/dm/name)" = lab-boot
test "$(cat /sys/class/block/loop0/loop/backing_file)" = /tmp/disk-boot_a
test "$(blockdev --getsize64 "$target")" = 4194304
test "$(blockdev --getro "$target")" = 1
test "$(cat /sys/class/block/loop2/loop/backing_file)" = /storage.img
timeout 30 twrp mount /external_sd
grep -q '^/dev/block/loop2 /external_sd ext4 rw,' /proc/mounts
base=/external_sd/TWRP/BACKUPS/lab
timeout 60 twrp backup B interrupted >/tmp/io-backup 2>&1 || true
grep 'Error reading source fd' /tmp/recovery.log
grep 'J706F: raw backup incomplete' /tmp/recovery.log
test -f "$base/interrupted/.j706f-incomplete"
test -z "$(find "$base/interrupted" -name '*.win*')"
if grep -q 'BACKUP COMPLETED' /tmp/recovery.log; then exit 1; fi
echo 'PASS interrupted backup left no image, digest or partial file'

# Put distinct bytes on either side of the fault boundary. The first MiB
# can change before an error. A failed restore does not imply rollback.
folder=$base/restore-test
mkdir -p "$folder"
image=$folder/boot.emmc.win
cp /tmp/disk-boot_a "$image"
cp "$image" /tmp/original
printf 'HEAD' | dd of="$image" conv=notrunc
printf 'TAIL' | dd of="$image" bs=1 seek=2097152 conv=notrunc
digest() {
    (cd "$folder"
        sha256sum boot.emmc.win >boot.emmc.win.sha2
        hash=$(cut -d' ' -f1 boot.emmc.win.sha2)
        printf 'J706F-raw-v1\ndevice=J706F\npartition=boot_a\nbytes=4194304\nsha256=%s\n' "$hash" >.j706f-boot
    )
}
digest
# Exhaust a bounded tmpfs during restore, without unlocking the source.
mkdir /tmp/j706f-lab
mount -t tmpfs -o size=1m,mode=0700 tmpfs /tmp/j706f-lab
scratch=/tmp/j706f-lab/boot.img
truncate -s 4194304 "$scratch"
timeout 60 twrp restore "$folder" B >/tmp/io-restore 2>&1 || true
grep 'J706F: raw restore interrupted' /tmp/recovery.log
if grep -q 'RESTORE COMPLETED' /tmp/recovery.log; then exit 1; fi
sync
test "$(head -c 4 "$scratch")" = HEAD
if cmp "$scratch" "$image"; then exit 1; fi
echo 'PASS interrupted restore reported failure after a partial write'

# Repair the guest mapping and retry from a complete, verified source.
cp /tmp/original "$image"
digest
/io-fault repair
test "$(blockdev --getro "$target")" = 1
umount /tmp/j706f-lab
truncate -s 4194304 "$scratch"
timeout 60 twrp restore "$folder" B
sync
test "$(blockdev --getro "$target")" = 1
grep 'RESTORE COMPLETED' /tmp/recovery.log
cmp "$scratch" /tmp/original
timeout 60 twrp backup B retry
(cd "$base/retry"; sha256sum -c boot.emmc.win.sha2)
cmp "$base/retry/boot.emmc.win" /tmp/original
echo 'PASS backup and restore retry after repairing the RAM mapping'
