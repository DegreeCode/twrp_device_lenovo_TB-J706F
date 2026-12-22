#!/system/bin/sh
# The only writable disk is the initramfs copy of the generated volume.
set -eu
test "$(getprop ro.boot.j706f_lab)" = 1
grep -q ' /tmp tmpfs ' /proc/mounts
test "$(cat /sys/class/block/loop2/loop/backing_file)" = /storage.img
test "$(blockdev --getsize64 /dev/block/loop2)" = 83886080
timeout 30 twrp mount /external_sd
case "$(cat /media-kind)" in
    fat32) fs=vfat;;
    exfat) fs=exfat;;
    ntfs) fs=fuseblk;;
    *) exit 1;;
esac
grep "^/dev/block/loop2 /external_sd $fs rw," /proc/mounts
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
echo "PASS $fs external backup and RAM restore"
# Scale the chunk size down in RAM to exercise all boundaries.
parts=/external_sd/pieces
sh /parts.sh split "$base/boot.emmc.win" "$parts" 1000000
test "$(find "$parts" -name 'part-*' | wc -l)" = 5
mv "$parts/part-aaaa" /tmp/first
if sh /parts.sh join "$parts" /tmp/rebuilt; then exit 1; fi
test ! -e /tmp/rebuilt
cp /tmp/first "$parts/part-aaaa"
printf 'BAD' | dd of="$parts/part-aaaa" conv=notrunc
if sh /parts.sh join "$parts" /tmp/rebuilt; then exit 1; fi
test ! -e /tmp/rebuilt
cp /tmp/first "$parts/part-aaaa"
sh /parts.sh join "$parts" /tmp/rebuilt
cmp /tmp/rebuilt "$target"
echo "PASS $fs split backup, missing and damaged chunks, exact reassembly"
. /hotplug.sh
