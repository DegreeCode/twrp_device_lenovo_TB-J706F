#!/system/bin/sh
set -eu
test "$(getprop ro.boot.j706f_lab)" = 1
test "$(getprop ro.boot.serialno)" = lab
grep -q ' /tmp tmpfs ' /proc/mounts
disk=/dev/block/loop18
if [ ! -b "$disk" ]; then mknod "$disk" b 7 18; fi
test "$(blockdev --getsize64 "$disk")" = 0
losetup "$disk" /fscrypt.img
test "$(cat /sys/class/block/loop18/loop/backing_file)" = /fscrypt.img
mkdir /tmp/lab-fbe
mount -t ext4 -o nodev,nosuid,noexec "$disk" /tmp/lab-fbe
/fscrypt-test
umount /tmp/lab-fbe
# Some mount helpers mark loop devices for automatic detach.
if [ -e /sys/class/block/loop18/loop/backing_file ]; then losetup -d "$disk"; fi
test ! -e /sys/class/block/loop18/loop/backing_file
if grep -aq 'j706f-guest-encrypted-data-on-temporary-ext4' /fscrypt.img; then exit 1; else test "$?" = 1; fi
echo 'PASS no plaintext marker in disposable ext4 image'

test ! -e /tmp/j706f-export.partial
mkdir /tmp/verify-backup
(cd /tmp; tar -cf backup.tar j706f-export.bin)
(cd /tmp/verify-backup; tar -xf /tmp/backup.tar)
cmp /tmp/j706f-export.bin /tmp/verify-backup/j706f-export.bin
echo 'PASS encrypted-source file archive and recovery in RAM'
