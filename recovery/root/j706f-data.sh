#!/system/bin/sh
# Manage a strictly read-only FBE-decrypted /data session on Lenovo TB-J706F.
# Physical userdata and all 33 protected ROW partitions remain BLKROSET=1.
set -eu
umask 077
REFS=/tmp/j706f-fbe-refs
LOCK_TYPE=/tmp/j706f-lock-type
fail() { echo "J706F: $*" >&2; exit 1; }

bind_media_ro() {
    test -d /data/media/0 || fail 'missing /data/media/0'
    mkdir -p /sdcard
    if ! grep -q ' /sdcard ' /proc/mounts; then
        mount --bind /data/media/0 /sdcard
        mount -o remount,ro,bind /sdcard
    fi
}

lock_session() {
    if grep -q ' /sdcard ' /proc/mounts; then
        umount /sdcard || true
    fi
    if [ -f "$REFS" ] && grep -q ' /data ' /proc/mounts; then
        while IFS= read -r ref; do
            [ -n "$ref" ] || continue
            j706f-decrypt --evict "$ref" || true
        done <"$REFS"
    fi
    rm -f "$REFS" "$LOCK_TYPE"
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
        grep ' /sdcard ' /proc/mounts || true
        test -f "$REFS" && echo "refs=$(wc -l <"$REFS")" || echo 'refs=0'
        exit 0
        ;;
    ce-stdin)
        test "$(id -u)" = 0 || fail 'requires recovery root'
        test -z "$(getprop ro.boot.j706f_lab)" || fail 'no userdata unlock in the lab'
        grep -q ' /data ' /proc/mounts || fail '/data is not mounted'
        ce_out=$(j706f-decrypt --ce-stdin)
        printf '%s\n' "$ce_out"
        printf '%s\n' "$ce_out" | sed -n 's/.*ref=\([0-9a-f]*\).*/\1/p' >>"$REFS"
        bind_media_ro
        printf 'unlocked\n' >"$LOCK_TYPE"
        echo 'J706F: read-only /data unlocked'
        exit 0
        ;;
    de-init|unlock|unlock-stdin) ;;
    *) fail 'expected de-init, ce-stdin, unlock, unlock-stdin, status or lock';;
esac

test "$(id -u)" = 0 || fail 'requires recovery root'
test "$(getprop init.svc.recovery)" = running || fail 'recovery inactive'
test -z "$(getprop ro.boot.j706f_lab)" || fail 'no userdata unlock in the lab'
test "$(blockdev --getro /dev/block/by-name/userdata)" = 1 || fail 'userdata is not read-only'
! grep -q ' /data ' /proc/mounts || fail '/data is already mounted'

trap lock_session EXIT
if ! grep -q ' /vendor ' /proc/mounts; then
    mkdir -p /vendor
    mount -t ext4 -o ro,noload /dev/block/mapper/vendor_a /vendor
fi
sh /system/etc/j706f-security.sh start >/dev/null
mkdir -p /data
mount -t f2fs -o ro,inlinecrypt,disable_roll_forward /dev/block/by-name/userdata /data

rm -f "$REFS" "$LOCK_TYPE"
de_out=$(j706f-decrypt --de)
printf '%s\n' "$de_out"
printf '%s\n' "$de_out" | sed -n 's/.*ref=\([0-9a-f]*\).*/\1/p' >"$REFS"
ltype=$(printf '%s\n' "$de_out" | sed -n 's/^lock_type=//p' | head -n 1)
[ -n "$ltype" ] || ltype=none

if [ "$1" = de-init ]; then
    if [ "$ltype" = none ]; then
        ce_out=$(j706f-decrypt --ce-default)
        printf '%s\n' "$ce_out"
        printf '%s\n' "$ce_out" | sed -n 's/.*ref=\([0-9a-f]*\).*/\1/p' >>"$REFS"
        bind_media_ro
        printf 'unlocked\n' >"$LOCK_TYPE"
        echo 'J706F: read-only /data unlocked'
    else
        printf '%s\n' "$ltype" >"$LOCK_TYPE"
        echo "J706F: read-only /data DE unlocked, awaiting $ltype"
    fi
    trap - EXIT
    exit 0
fi

if [ "$1" = unlock-stdin ]; then
    ce_out=$(j706f-decrypt --ce-stdin)
else
    ce_out=$(j706f-decrypt --ce-default)
fi
printf '%s\n' "$ce_out"
printf '%s\n' "$ce_out" | sed -n 's/.*ref=\([0-9a-f]*\).*/\1/p' >>"$REFS"
bind_media_ro
printf 'unlocked\n' >"$LOCK_TYPE"

trap - EXIT
echo 'J706F: read-only /data unlocked'
