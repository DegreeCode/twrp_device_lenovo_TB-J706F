# Recovery can only write an isolated RAM file. Keep both boot devices locked.
grep -q 'androidboot.serialno=lab' /proc/cmdline
test "$(getprop ro.boot.j706f_lab)" = 1
test "$(blockdev --getro /dev/block/by-name/boot)" = 1
mkdir -m 700 /tmp/j706f-lab
target=/tmp/j706f-lab/boot.img
truncate -s 4194304 "$target"
printf 'TEST' | dd of="$target" conv=notrunc
sync
sha256sum "$target" > /tmp/altered
win=$folder/boot.emmc.win
valid=/tmp/known-good
cp "$win" "$valid"
reject_restore() {
    count=$(grep -c "$1" /tmp/recovery.log || true)
    timeout 60 twrp restore "$folder" "${3:-B}" > /tmp/reject 2>&1 || true
    sha256sum -c /tmp/altered
    test "$(grep -c "$1" /tmp/recovery.log)" -gt "$count"
    echo "PASS rejected $2"
}
reject_restore 'restore destination denied' mixed-targets BR
mv "$target" /tmp/decoy
ln -s /tmp/decoy "$target"
reject_restore 'RAM target denied' linked-target
unlink "$target"
mv /tmp/decoy "$target"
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
test "$(blockdev --getro /dev/block/by-name/boot)" = 1
cmp "$target" "$valid"
echo "PASS TWRP restored exact boot image to $target"
