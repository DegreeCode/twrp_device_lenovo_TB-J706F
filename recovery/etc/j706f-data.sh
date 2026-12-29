#!/system/bin/sh
# Manage a strictly read-only FBE-decrypted /data session on Lenovo TB-J706F.
# Physical userdata and all 33 protected ROW partitions remain BLKROSET=1.
set -eu
umask 077
REFS=/tmp/j706f-fbe-refs
LOCK_TYPE=/tmp/j706f-lock-type
RELOCK=/tmp/j706f-relocking
MTP_ACTIVE=/tmp/j706f-mtp-active
OP=/tmp/j706f-data-operation
fail() { echo "J706F: $*" >&2; exit 1; }
is_mounted() {
    mounted=$(awk -v m="$1" '$2 == m { found=1 } END { print found+0 }' /proc/mounts) ||
        fail 'cannot inspect mount table'
    [ "$mounted" = 1 ]
}
slot=$(getprop ro.boot.slot_suffix)
case "$slot" in _a|_b) ;; *) fail 'unsupported slot' ;; esac
vendor_name="vendor${slot}"

verify_media_mount() {
    # A bind mount shares userdata's device number. Check its root too, and
    # reject stacked mounts even if the topmost one looks like ours.
    userdata_dev=$(cat /sys/class/block/sda15/dev) || return 1
    awk -v dev="$userdata_dev" -v require_ro="$1" '
        $5 == "/sdcard" {
            count++
            if ($3 != dev || $4 != "/media/0") bad=1
            if (require_ro && !index("," $6 ",", ",ro,")) bad=1
        }
        END { if (count != 1 || bad) exit 1 }
    ' /proc/self/mountinfo || {
        echo 'J706F: unexpected /sdcard mount or options' >&2
        return 1
    }
}

bind_media_ro() {
    if [ ! -d /data/media/0 ]; then
        echo 'J706F: missing /data/media/0' >&2
        return 1
    fi
    [ ! -L /sdcard ] || return 1
    mkdir -p /sdcard || return 1
    if ! is_mounted /sdcard; then
        mount --bind /data/media/0 /sdcard || return 1
    fi
    verify_media_mount 0 || return 1
    mount -o remount,ro,bind /sdcard || return 1
    verify_media_mount 1
}

unmount_session_path() {
    if is_mounted "$1" && { ! umount "$1" || is_mounted "$1"; }; then
        echo "J706F: failed to unmount $1" >&2
        return 1
    fi
    return 0
}

stop_mtp() {
    # Recovery owns the child and its control pipe. Do not signal a PID from
    # the shell or reset USB underneath an ADB-initiated lock operation.
    # Recovery clears its own GUI state while waiting for this helper.
    # External callers can also request that reset when MTP is off.
    if [ -e "$MTP_ACTIVE" ] ||
       { [ "${J706F_DATA_CALLER:-}" != recovery ] && [ -p /system/bin/orsin ]; }; then
        [ ! -e "$MTP_ACTIVE" ] || [ -d "$MTP_ACTIVE" ] || return 1
        answer=$(timeout 5 twrp j706f-stop-mtp) || return 1
        [ "$answer" = J706F_MTP_STOPPED ] || return 1
    fi
    [ ! -e "$MTP_ACTIVE" ]
}

evict_refs() {
    if [ ! -s "$REFS" ]; then
        [ ! -e "$LOCK_TYPE" ] || { echo 'J706F: missing session references' >&2; return 1; }
        return 0
    fi
    is_mounted /data || { echo 'J706F: missing /data for pending key removal' >&2; return 1; }
    evict_ok=1
    attempted=0
    while IFS= read -r ref || [ -n "$ref" ]; do
        [ -n "$ref" ] || return 1
        attempted=1
        if ! printf '%s\n' "$ref" | j706f-decrypt --evict-stdin; then
            echo 'J706F: key removal unconfirmed' >&2
            evict_ok=0
        fi
    done <"$REFS" || return 1
    [ "$attempted" = 1 ] && [ "$evict_ok" = 1 ]
}

lock_session() {
    # Keep the guard across failures, including a failed /sdcard unmount.
    # A later lock can retry while the same filesystem is still mounted.
    mkdir -p "$RELOCK" || return 1
    if [ -f "$LOCK_TYPE" ]; then
        printf 'relocking\n' >"$LOCK_TYPE" || return 1
    fi
    stop_mtp || { echo 'J706F: MTP shutdown unconfirmed' >&2; return 1; }
    foreign_sdcard=0
    if is_mounted /sdcard; then
        if verify_media_mount 0; then
            unmount_session_path /sdcard || return 1
        else
            # Leave foreign mounts alone, but still revoke our keys and close the session.
            foreign_sdcard=1
        fi
    fi
    evict_refs || return 1
    unmount_session_path /data || return 1
    rm -f "$REFS" "$LOCK_TYPE" || return 1
    sh /system/etc/j706f-security.sh stop || return 1
    if is_mounted /vendor; then
        timeout 10 j706f-fbe --unmount-vendor || {
            echo 'J706F: vendor unmount incomplete' >&2
            return 1
        }
        if is_mounted /vendor; then
            echo 'J706F: vendor mount still present after umount' >&2
            return 1
        fi
    fi
    [ "$foreign_sdcard" = 0 ] || return 1
    rmdir "$RELOCK" || return 1
}

load_profile() {
    profile_env=$(j706f-profile --env /vendor) || fail 'unsupported vendor security profile'
    eval "$profile_env"
    case "${DATA_FS:-}:${DATA_MOUNT_OPTS:-}" in
        f2fs:ro,inlinecrypt,nodiscard,background_gc=off|f2fs:ro,nodiscard,background_gc=off|ext4:ro,noload) ;;
        *) fail 'unsupported data mount options' ;;
    esac
    test "${UNLOCK_SUPPORTED:-0}" = 1 || fail 'unsupported vendor security profile'
}

mount_data_ro() {
    # On the ROW kernel both disable_roll_forward and norecovery run quota
    # initialization even in check-only mode. Use the locked-device branch.
    if [ "$DATA_FS" = f2fs ]; then
        test "$(uname -r)" = '4.14.190-perf+' || fail 'unexpected F2FS kernel'
        j706f-profile --check-f2fs || fail 'F2FS needs a clean shutdown; leaving /data locked'
    fi
    test "$(readlink -f /dev/block/by-name/userdata)" = /dev/block/sda15 ||
        fail 'unexpected userdata device'
    test "$(cat /sys/class/block/sda15/ro)" = 1 || fail 'userdata lock missing'
    test "$(blockdev --getro /dev/block/by-name/userdata)" = 1 || fail 'userdata unlocked before mount'
    mount -t "$DATA_FS" -o "$DATA_MOUNT_OPTS" /dev/block/by-name/userdata /data ||
        fail 'read-only /data mount failed; leaving /data locked'
    test "$(blockdev --getro /dev/block/by-name/userdata)" = 1 || fail 'userdata unlocked during mount'
    test "$(cat /sys/class/block/sda15/ro)" = 1 || fail 'userdata lock lost'
    awk -v dev="$(cat /sys/class/block/sda15/dev)" -v fs="$DATA_FS" -v opts="$DATA_MOUNT_OPTS" '
        $5 == "/data" {
            count++
            if ($3 != dev || $4 != "/" || $6 !~ /^ro,/) exit 1
            for (i=7; i<=NF && $i!="-"; i++) {}
            if (i+3 != NF || $(i+1) != fs || $NF !~ /^ro,/) exit 1
            if (fs == "f2fs") {
                actual = "," $NF ","
                if (!index(actual, ",nodiscard,") || !index(actual, ",background_gc=off,") ||
                    index(actual, ",disable_roll_forward,") || index(actual, ",norecovery,") ||
                    (index(actual, ",inlinecrypt,") > 0) != (index(opts, ",inlinecrypt,") > 0)) exit 1
            }
        }
        END { if (count != 1) exit 1 }
    ' /proc/self/mountinfo || fail 'unsafe /data mount; refusing key installation'
}

case "${1:-}" in
    lock|ce-stdin|de-init|unlock|unlock-stdin)
        test "$(id -u)" = 0 || fail 'requires recovery root'
        test "$(getprop init.svc.recovery)" = running || fail 'recovery inactive'
        test -z "$(getprop ro.boot.j706f_lab)" || fail 'no userdata session in the lab'
        test "$(stat -f -c %T /tmp)" = tmpfs || fail 'session state requires tmpfs'
        mkdir "$OP" || fail 'another data operation is active'
        trap 'rmdir "$OP"' EXIT
        if [ "$1" != lock ]; then
            [ ! -e "$RELOCK" ] || fail 'relock pending'
            [ ! -L /sdcard ] || fail 'refusing /sdcard symlink'
            if is_mounted /sdcard; then
                verify_media_mount 0 || fail 'refusing foreign /sdcard mount'
            fi
        fi
        ;;
esac

case "${1:-}" in
    lock)
        lock_session || fail 'read-only session cleanup incomplete'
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
        is_mounted /data || fail '/data is not mounted'
        ce_out=$(j706f-decrypt --ce-stdin)
        ce_ref=$(printf '%s\n' "$ce_out" | sed -n 's/.*ref=\([0-9a-f]*\).*/\1/p')
        [ -n "$ce_ref" ] || fail 'missing CE session reference'
        printf '%s\n' "$ce_ref" >>"$REFS"
        if ! bind_media_ro; then
            lock_session || echo 'J706F: session cleanup incomplete' >&2
            fail 'failed to mount /sdcard read-only'
        fi
        printf 'unlocked\n' >"$LOCK_TYPE"
        echo 'J706F: read-only /data unlocked'
        exit 0
        ;;
    de-init|unlock|unlock-stdin) ;;
    *) fail 'expected de-init, ce-stdin, unlock, unlock-stdin, status or lock';;
esac

test "$(blockdev --getro /dev/block/by-name/userdata)" = 1 || fail 'userdata is not read-only'
! is_mounted /data || fail '/data is already mounted'

trap 'lock_session || echo "J706F: session cleanup incomplete" >&2; rmdir "$OP"' EXIT
if ! is_mounted /vendor; then
    mkdir -p /vendor
    mount -t ext4 -o ro,noload "/dev/block/mapper/${vendor_name}" /vendor
fi
load_profile
sh /system/etc/j706f-security.sh start >/dev/null
mkdir -p /data
mount_data_ro

rm -f "$REFS" "$LOCK_TYPE"
de_status=0
de_out=$(j706f-decrypt --de) || de_status=$?
printf '%s\n' "$de_out" | sed -n 's/.*ref=\([0-9a-f]*\).*/\1/p' >"$REFS"
[ "$de_status" = 0 ] || fail 'DE unlock failed'
test "$(awk 'END {print NR}' "$REFS")" = 2 || fail 'unexpected DE reference count'
ltype=$(printf '%s\n' "$de_out" | sed -n 's/^lock_type=//p' | head -n 1)
[ -n "$ltype" ] || fail 'missing lock type'

if [ "$1" = de-init ]; then
    if [ "$ltype" = none ] ||
       { [ "$ltype" = default ] && [ -f /data/misc/vold/user_keys/ce/0/current/keymaster_key_blob ]; }; then
        ce_out=$(j706f-decrypt --ce-default)
        printf '%s\n' "$ce_out" | sed -n 's/.*ref=\([0-9a-f]*\).*/\1/p' >>"$REFS"
        test "$(awk 'END {print NR}' "$REFS")" = 3 || fail 'unexpected CE reference count'
        bind_media_ro
        printf 'unlocked\n' >"$LOCK_TYPE"
        echo 'J706F: read-only /data unlocked'
    else
        printf '%s\n' "$ltype" >"$LOCK_TYPE"
        echo "J706F: read-only /data DE unlocked, awaiting $ltype"
    fi
    trap 'rmdir "$OP"' EXIT
    exit 0
fi

if [ "$1" = unlock-stdin ]; then
    ce_out=$(j706f-decrypt --ce-stdin)
else
    ce_out=$(j706f-decrypt --ce-default)
fi
printf '%s\n' "$ce_out" | sed -n 's/.*ref=\([0-9a-f]*\).*/\1/p' >>"$REFS"
test "$(awk 'END {print NR}' "$REFS")" = 3 || fail 'unexpected CE reference count'
bind_media_ro
printf 'unlocked\n' >"$LOCK_TYPE"

trap 'rmdir "$OP"' EXIT
echo 'J706F: read-only /data unlocked'
