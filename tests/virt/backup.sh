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
timeout 60 twrp backup BR baseline
folder=/external_sd/TWRP/BACKUPS/lab/baseline
test -d "$folder"
for part in boot recovery; do
    file=$part.emmc.win
    test "$(stat -c %s "$folder/$file")" = 4194304
    (cd "$folder"; sha256sum -c "$file.sha2")
    cmp "$folder/$file" "/tmp/disk-$part$slot"
done
echo "PASS boot and recovery SHA-256 backups for $slot"
