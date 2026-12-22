#!/system/bin/sh
# A complete synthetic super image is restored only to a second RAM file.
set -eu
test "$(getprop ro.boot.j706f_lab)" = 1
grep -q ' /tmp tmpfs ' /proc/mounts
test "$(cat /sys/class/block/loop2/loop/backing_file)" = /storage.img
test "$(readlink -f /dev/block/by-name/super)" = /dev/block/loop14
test "$(blockdev --getro /dev/block/loop14)" = 1
timeout 30 twrp mount /external_sd
grep -q '^/dev/block/loop2 /external_sd ext4 rw,' /proc/mounts
mkdir /external_sd/super-set
cd /external_sd/super-set
dd if=/dev/block/loop14 of=super.img bs=1M
sync
sha256sum super.img >super.sha256
cmp super.img /super.img
cp super.img /tmp/super-restored.img
cmp /tmp/super-restored.img /super.img
for index in 0 1; do
    lpdump --slot="$index" /tmp/super-restored.img >"/tmp/lp$index"
    for part in system system_ext vendor product; do
        for slot in a b; do
            grep -q "${part}_$slot" "/tmp/lp$index"
        done
    done
done
echo 'PASS both super metadata slots and all eight logical names'
# Test the logical extents, independently of the metadata parser.
index=1
for slot in a b; do
    for name in system system_ext product vendor; do
        dd if=/tmp/super-restored.img bs=1M skip="$index" count=8 of=/tmp/extent
        hash=$(sha256sum /tmp/extent | cut -c1-64)
        grep -Fx "$hash  ${name}_$slot" /logical.sha256
        index=$((index+8))
    done
done
printf 'bad' | dd of=super.img bs=1 seek=12288 conv=notrunc
if sha256sum -c super.sha256; then exit 1; fi
cmp /tmp/super-restored.img /super.img
echo 'PASS super round trip, logical data and corruption detection'
