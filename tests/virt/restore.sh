# Only relax the simulated active boot target. Check identity, size, backing
# file, and the guest marker before modifying the disposable loop device.
case "$slot" in
    _a) target=/dev/block/loop0;;
    _b) target=/dev/block/loop1;;
    *) exit 1;;
esac
test "$(readlink -f /dev/block/by-name/boot)" = "$target"
test "$(cat /sys/class/block/${target##*/}/loop/backing_file)" = "/tmp/disk-boot$slot"
test "$(blockdev --getsize64 "$target")" = 4194304
grep -q 'androidboot.serialno=lab' /proc/cmdline
blockdev --setrw "$target"
printf 'TEST' | dd of="$target" conv=notrunc
sync
sha256sum "$target" > /tmp/altered
win=$folder/boot.emmc.win
valid=/tmp/known-good
cp "$win" "$valid"
reject_restore() {
    count=$(grep -c "$1" /tmp/recovery.log || true)
    timeout 60 twrp restore "$folder" B > /tmp/reject 2>&1 || true
    sha256sum -c /tmp/altered
    test "$(grep -c "$1" /tmp/recovery.log)" -gt "$count"
    echo "PASS rejected $2"
}
touch "$folder/.j706f-incomplete"
reject_restore "refusing interrupted backup set" interrupted-set
rm "$folder/.j706f-incomplete"
mv "$win.sha2" /tmp/original.sha2
reject_restore 'missing or invalid raw restore digest' missing-digest
mv /tmp/original.sha2 "$win.sha2"
printf 'BROKEN' | dd of="$win" conv=notrunc
reject_restore 'missing or invalid raw restore digest' corrupt-backup
truncate -s 1024 "$win"
(cd "$folder"; sha256sum boot.emmc.win >boot.emmc.win.sha2)
reject_restore 'raw restore size mismatch' truncated-backup
cp "$valid" "$win"
(cd "$folder"; sha256sum boot.emmc.win >boot.emmc.win.sha2)
timeout 60 twrp restore "$folder" B
sync
blockdev --setro "$target"
cmp "$target" "$valid"
echo "PASS TWRP restored exact boot image to $target"
