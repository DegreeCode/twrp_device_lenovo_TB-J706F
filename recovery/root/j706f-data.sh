#!/system/bin/sh
# Manage a strictly read-only FBE-decrypted /data session on Lenovo TB-J706F.
# Physical userdata and all 33 protected ROW partitions remain BLKROSET=1.
set -eu
umask 077
REFS=/tmp/j706f-fbe-refs
LOCK_TYPE=/tmp/j706f-lock-type
fail() { echo "J706F: $*" >&2; exit 1; }
is_mounted() { awk -v m="$1" '$2 == m { found=1 } END { exit !found }' /proc/mounts; }
slot=$(getprop ro.boot.slot_suffix)
case "$slot" in _a|_b) ;; *) fail 'unsupported slot' ;; esac
vendor_name="vendor${slot}"

bind_media_ro() {
    if [ ! -d /data/media/0 ]; then
        echo 'J706F: missing /data/media/0' >&2
        return 1
    fi
    mkdir -p /sdcard || return 1
    if ! is_mounted /sdcard; then
        mount --bind /data/media/0 /sdcard || return 1
    fi
    mount -o remount,ro,bind /sdcard || return 1
    sdcard_ro=0
    while read -r _dev sdcard_mnt _fs sdcard_opts _rest; do
        if [ "$sdcard_mnt" = /sdcard ]; then
            case ",$sdcard_opts," in
                *,ro,*) sdcard_ro=1 ;;
            esac
        fi
    done </proc/mounts
    if [ "$sdcard_ro" != 1 ]; then
        echo 'J706F: /sdcard is not read-only' >&2
        return 1
    fi
    return 0
}

unmount_session_path() {
    if is_mounted "$1" && { ! umount "$1" || is_mounted "$1"; }; then
        echo "J706F: failed to unmount $1" >&2
        return 1
    fi
    return 0
}

lock_session() {
    sdcard_ok=1
    evict_ok=1
    data_ok=1
    cleanup_ok=1
    unmount_session_path /sdcard || sdcard_ok=0
    if [ -f "$REFS" ]; then
        if is_mounted /data; then
            while IFS= read -r ref || [ -n "$ref" ]; do
                [ -n "$ref" ] || continue
                if ! j706f-decrypt --evict "$ref"; then
                    echo 'J706F: failed to evict /data key' >&2
                    evict_ok=0
                fi
            done <"$REFS" || {
                echo 'J706F: failed to read /data key references' >&2
                evict_ok=0
            }
        elif [ -s "$REFS" ]; then
            echo 'J706F: /data is not mounted; cannot evict key references' >&2
            evict_ok=0
        fi
    fi
    unmount_session_path /data || data_ok=0
    if ! sh /system/etc/j706f-security.sh stop; then
        echo 'J706F: failed to stop security services' >&2
        cleanup_ok=0
    fi
    unmount_session_path /vendor || cleanup_ok=0

    if [ "$evict_ok" = 1 ]; then
        rm -f "$REFS"
    fi
    if [ "$sdcard_ok" != 1 ] || [ "$evict_ok" != 1 ] || [ "$data_ok" != 1 ]; then
        return 1
    fi
    rm -f "$LOCK_TYPE"
    [ "$cleanup_ok" = 1 ]
}

load_profile() {
    profile_env=$(j706f-profile --env /vendor) || fail 'unsupported vendor security profile'
    eval "$profile_env"
    case "${DATA_FS:-}" in
        f2fs|ext4) ;;
        *) fail 'unsupported data filesystem' ;;
    esac
    case "${DATA_MOUNT_OPTS:-}" in
        ro,inlinecrypt,disable_roll_forward|ro,disable_roll_forward|ro,noload) ;;
        *) fail 'unsupported data mount options' ;;
    esac
    test "${UNLOCK_SUPPORTED:-0}" = 1 || fail 'unsupported vendor security profile'
}

case "${1:-}" in
    lock)
        lock_session
        echo 'J706F: read-only /data session closed'
        exit 0
        ;;
    status)
        if is_mounted /data; then awk '$2 == "/data"' /proc/mounts; else echo 'J706F: /data not mounted'; fi
        if is_mounted /sdcard; then awk '$2 == "/sdcard"' /proc/mounts; fi
        test -f "$REFS" && echo "refs=$(wc -l <"$REFS")" || echo 'refs=0'
        exit 0
        ;;
    ce-stdin)
        test "$(id -u)" = 0 || fail 'requires recovery root'
        test -z "$(getprop ro.boot.j706f_lab)" || fail 'no userdata unlock in the lab'
        is_mounted /data || fail '/data is not mounted'
        ce_out=$(j706f-decrypt --ce-stdin)
        printf '%s\n' "$ce_out"
        ce_ref=$(printf '%s\n' "$ce_out" | sed -n 's/.*ref=\([0-9a-f]*\).*/\1/p')
        [ -z "$ce_ref" ] || printf '%s\n' "$ce_ref" >>"$REFS"
        if ! bind_media_ro; then
            printf '%s\n' "$ce_ref" | while IFS= read -r ref; do
                [ -n "$ref" ] || continue
                j706f-decrypt --evict "$ref" || true
            done
            fail 'failed to mount /sdcard read-only'
        fi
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
! is_mounted /data || fail '/data is already mounted'

trap lock_session EXIT
if ! is_mounted /vendor; then
    mkdir -p /vendor
    mount -t ext4 -o ro,noload "/dev/block/mapper/${vendor_name}" /vendor
fi
load_profile
sh /system/etc/j706f-security.sh start >/dev/null
mkdir -p /data
mount -t "$DATA_FS" -o "$DATA_MOUNT_OPTS" /dev/block/by-name/userdata /data

rm -f "$REFS" "$LOCK_TYPE"
de_out=$(j706f-decrypt --de)
printf '%s\n' "$de_out"
printf '%s\n' "$de_out" | sed -n 's/.*ref=\([0-9a-f]*\).*/\1/p' >"$REFS"
ltype=$(printf '%s\n' "$de_out" | sed -n 's/^lock_type=//p' | head -n 1)
[ -n "$ltype" ] || ltype=none

if [ "$1" = de-init ]; then
    if [ "$ltype" = none ] ||
       { [ "$ltype" = default ] && [ -f /data/misc/vold/user_keys/ce/0/current/keymaster_key_blob ]; }; then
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
