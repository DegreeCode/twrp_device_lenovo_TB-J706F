#!/system/bin/sh
exec >/dev/console 2>&1
set -eu
finish() {
    if [ ! -e /tmp/passed ]; then tail -65 /tmp/recovery.log; fi
    echo o >/proc/sysrq-trigger
}
trap finish EXIT
grep -q 'androidboot.serialno=lab' /proc/cmdline
for i in $(seq 1 30); do
    if grep -q "Set page: 'main2'" /tmp/recovery.log; then break; fi
    sleep 1
done
grep -m1 'Starting TWRP' /tmp/recovery.log
grep -q "Set page: 'main2'" /tmp/recovery.log
timeout 20 twrp cmd "echo ready >/tmp/probe"
test "$(cat /tmp/probe)" = ready
test "$(cat /sys/class/block/loop0/loop/backing_file)" = /tmp/boot_a
ro=$(blockdev --getro /dev/block/loop0)
echo "LAB boot read-only=$ro"
test "$ro" = 1
if printf 'BAD' | dd of=/dev/block/loop0 conv=notrunc 2>/tmp/rejection; then exit 1; fi
cat /tmp/rejection
sha256sum -c /tmp/before
grep -q 'J706F: preserving block read-only flags' /tmp/recovery.log
echo 'PASS read-only flag survived TWRP startup and blocked a write'
touch /tmp/passed
echo 'LAB PASS'
