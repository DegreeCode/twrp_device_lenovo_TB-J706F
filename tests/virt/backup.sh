# Check both raw partitions and TWRP's own checksum sidecars. The destination
# is a dedicated disposable ext4 volume, never the emulated internal disk.
test "$(cat /sys/class/block/loop2/loop/backing_file)" = /storage.img
timeout 30 twrp mount /external_sd
grep -q '^/dev/block/loop2 /external_sd ext4 rw,' /proc/mounts
# Leave less than the 32 MiB reserve. This also exercises unsigned underflow.
dd if=/dev/zero of=/external_sd/fill bs=1M count=20
timeout 50 twrp backup BR lowspace > /tmp/lowspace 2>&1 || true
grep -i 'not enough free space' /tmp/recovery.log
test -z "$(find /external_sd -name '*.win')"
rm /external_sd/fill
echo 'PASS insufficient space refused before backup'

# Exercise a real short write after the normal reserve check. Only the
# guest disables that check, and only on the verified loop2 scratch volume.
timeout 20 twrp set tw_disable_free_space 1
if dd if=/dev/zero of=/external_sd/fill bs=1M count=60 2>/tmp/fill.log; then exit 1; fi
grep -i 'no space left' /tmp/fill.log
size=$(stat -c %s /external_sd/fill)
test "$size" -gt 2097152
truncate -s "$((size - 2097152))" /external_sd/fill
timeout 60 twrp backup B full >/tmp/full 2>&1 || true
timeout 20 twrp set tw_disable_free_space 0
grep "Error writing destination fd (No space left on device)" /tmp/recovery.log
grep 'J706F: raw backup incomplete' /tmp/recovery.log
test -f /external_sd/TWRP/BACKUPS/lab/full/.j706f-incomplete
if grep -q 'BACKUP COMPLETED' /tmp/recovery.log; then exit 1; fi
test -z "$(find /external_sd -name '*.win*')"
rm /external_sd/fill
echo 'PASS full disk during backup left no image, digest or partial file'

timeout 60 twrp backup BR baseline
folder=/external_sd/TWRP/BACKUPS/lab/baseline
test -d "$folder"
test ! -e "$folder/.j706f-incomplete"
for part in boot recovery; do
    file=$part.emmc.win
    test "$(stat -c %s "$folder/$file")" = 4194304
    (cd "$folder"; sha256sum -c "$file.sha2")
    cmp "$folder/$file" "/tmp/disk-$part$slot"
done
echo "PASS boot and recovery SHA-256 backups for $slot"
