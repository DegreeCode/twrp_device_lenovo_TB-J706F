#!/system/bin/sh
# Run ROW qseecomd in a private mount namespace with a tmpfs copy of ssd.
# Physical ssd stays BLKROSET=1 globally. Invoked only by j706f-security.sh.
set -eu
test "$(id -u)" = 0
test "$(getprop init.svc.recovery)" = running
test -z "$(getprop ro.boot.j706f_lab)"
test -f /tmp/j706f-ssd.img
test ! -L /tmp/j706f-ssd.img
exec /system/bin/unshare -m /system/bin/sh -c '
    set -eu
    mount -t tmpfs -o size=1m,mode=0755,nosuid,nodev,noexec tmpfs /dev/block/bootdevice/by-name
    ln -s /tmp/j706f-ssd.img /dev/block/bootdevice/by-name/ssd
    export LD_LIBRARY_PATH=/system/lib64:/vendor/lib64:/vendor/lib64/hw
    exec /vendor/bin/qseecomd
'
