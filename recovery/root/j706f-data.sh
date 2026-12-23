#!/system/bin/sh
# Manage a strictly read-only FBE-decrypted /data session on Lenovo TB-J706F.
# Physical userdata and all 33 protected ROW partitions remain BLKROSET=1.
set -eu
umask 077
REFS=/tmp/j706f-fbe-refs
fail() { echo "J706F: $*" >&2; exit 1; }

lock_session() {
    if [ -f "$REFS" ] && grep -q ' /data ' /proc/mounts; then
        while IFS= read -r ref; do
            [ -n "$ref" ] || continue
            j706f-decrypt --evict "$ref" || true
        done <"$REFS"
    fi
    rm -f "$REFS"
    if grep -q ' /data ' /proc/mounts; then
        umount /data || true
    fi
    sh /system/etc/j706f-security.sh stop || true
    if grep -q ' /vendor ' /proc/mounts; then
        umount /vendor || true
    fi
}

case "${1:-}" in
    lock)
        lock_session
        echo 'J706F: read-only /data session closed'
        exit 0
        ;;
    status)
        grep ' /data ' /proc/mounts || echo 'J706F: /data not mounted'
        test -f "$REFS" && echo "refs=$(wc -l <"$REFS")" || echo 'refs=0'
        exit 0
        ;;
    unlock|unlock-stdin) ;;
    *) fail 'expected unlock, unlock-stdin, status or lock';;
esac

test "$(id -u)" = 0 || fail 'requires recovery root'
test "$(getprop init.svc.recovery)" = running || fail 'recovery inactive'
test -z "$(getprop ro.boot.j706f_lab)" || fail 'no userdata unlock in the lab'
test "$(blockdev --getro /dev/block/by-name/userdata)" = 1 || fail 'userdata is not read-only'
! grep -q ' /data ' /proc/mounts || fail '/data is already mounted'

trap lock_session EXIT
if ! grep -q ' /vendor ' /proc/mounts; then
    twrp mount vendor >/dev/null
fi
sh /system/etc/j706f-security.sh start >/dev/null
mkdir -p /data
mount -t f2fs -o ro,inlinecrypt,disable_roll_forward /dev/block/by-name/userdata /data

rm -f "$REFS"
de_out=$(j706f-decrypt --de)
printf '%s\n' "$de_out"
printf '%s\n' "$de_out" | sed -n 's/.*ref=\([0-9a-f]*\).*/\1/p' >"$REFS"

if [ "$1" = unlock-stdin ]; then
    ce_out=$(j706f-decrypt --ce-stdin)
else
    ce_out=$(j706f-decrypt --ce-default)
fi
printf '%s\n' "$ce_out"
printf '%s\n' "$ce_out" | sed -n 's/.*ref=\([0-9a-f]*\).*/\1/p' >>"$REFS"

trap - EXIT
echo 'J706F: read-only /data unlocked'
