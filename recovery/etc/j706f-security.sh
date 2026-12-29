#!/system/bin/sh
# Invoked as root from recovery. The caller mounts vendor read-only.
set -eu
umask 077
fail() { echo "J706F: $*" >&2; exit 1; }
short_sleep() { sleep 0.1 2>/dev/null || sleep 1; }
restore_nodes() {
    for node in /dev/qseecom /dev/ion /dev/0:0:0:49476; do
        if [ -c "$node" ]; then
            chown root:root "$node" || true
            chmod 0600 "$node" || true
        fi
    done
}
stop_all() {
    # A stop request is asynchronous. Leave the RAM copy and device nodes
    # intact until the services which use them have actually stopped.
    pending=
    for name in j706f-gatekeeper j706f-keymaster j706f-keymaster-41 j706f-qsee j706f-qseecomd; do
        state=$(getprop "init.svc.$name") || return 1
        case "$state" in
            ''|stopped) continue ;; # An unused HAL may never have started.
        esac
        pending="$pending $name"
        stop "$name" || echo "J706F: stop request failed for $name" >&2
    done
    attempt=0
    while [ -n "$pending" ]; do
        waiting=
        for name in $pending; do
            state=$(getprop "init.svc.$name") || return 1
            [ "$state" = stopped ] || waiting="$waiting $name"
        done
        pending=$waiting
        [ -n "$pending" ] || break
        attempt=$((attempt + 1))
        if [ "$attempt" -ge 30 ]; then
            echo "J706F: vendor services still active:$pending" >&2
            return 1
        fi
        short_sleep
    done
    restore_nodes
    if [ -f /tmp/j706f-ssd.img ] && [ -f /tmp/j706f-ssd.sha256 ]; then
        if sha256sum -c /tmp/j706f-ssd.sha256 >/dev/null 2>&1; then
            echo 'J706F: ssd RAM copy unchanged'
        else
            echo 'J706F: warning: ssd RAM copy modified during session' >&2
        fi
    fi
    rm -f /tmp/j706f-ssd.img /tmp/j706f-ssd.sha256 /tmp/j706f-hal-status
}
case "${1:-}" in
    stop) stop_all; exit 0;;
    check|start) ;;
    *) fail 'expected check, start or stop';;
esac
test "$(id -u)" = 0 || fail 'requires recovery root'
test "$(getprop init.svc.recovery)" = running || fail 'recovery inactive'
test -z "$(getprop ro.boot.j706f_lab)" || fail 'no vendor execution in the lab'
test "$(getprop ro.product.vendor.device)" = J706F || fail 'device mismatch'
slot=$(getprop ro.boot.slot_suffix)
case "$slot" in _a|_b) ;; *) fail 'unsupported slot' ;; esac
vendor_name="vendor${slot}"
test "$(getprop hwservicemanager.ready)" = true || fail 'hwservicemanager unavailable'
timeout 15 j706f-fbe --status >/dev/null || fail 'isolation check failed'
for p in boot_a boot_b recovery_a recovery_b dtbo_a dtbo_b vbmeta_a vbmeta_b vbmeta_system_a vbmeta_system_b super metadata userdata misc persist \
    ssd keystore frp fpinfo lenovocust lenovoraw cdt ddr devinfo dip spunvm limits uefivarstore secdata modemst1 modemst2 fsg fsc; do
    test "$(blockdev --getro /dev/block/by-name/$p)" = 1 || fail "unprotected $p"
done
dev=$(readlink -f "/dev/block/mapper/${vendor_name}")
test -b "$dev" && test "$(blockdev --getro "$dev")" = 1 || fail 'vendor block is writable'
test "$(cat "/sys/class/block/${dev##*/}/dm/name")" = "$vendor_name" || fail 'unexpected mapping'
mount=$(awk '$2=="/vendor" && $3=="ext4" && $4 ~ /^ro,/ {count++; dev=$1} END {if (count == 1) print dev}' /proc/mounts)
test -n "$mount" && test "$(readlink -f "$mount")" = "$dev" || fail 'vendor is not mounted read-only'
test -c /dev/qseecom || fail 'missing QSEECom driver'
test -c /dev/ion || fail 'missing ION driver'
test -c /dev/0:0:0:49476 || fail 'missing RPMB BSG node'
profile_env=$(j706f-profile --env /vendor) || fail 'unsupported vendor security profile'
eval "$profile_env"
case "${PIN_MODE:-}" in
    strict_sha256)
        test -f "$PIN_FILE" || fail 'vendor service or library mismatch'
        sha256sum -c "$PIN_FILE" >/dev/null || fail 'vendor service or library mismatch'
        ;;
    dynamic_elf_verified)
        test "${UNLOCK_SUPPORTED:-0}" = 1 || fail 'unsupported vendor security profile'
        ;;
    *) fail 'unsupported vendor security profile' ;;
esac
if [ "${HAL_KEYMASTER:-hidl_4_0}" = hidl_4_1 ]; then
    km_svc=j706f-keymaster-41
    km_reg='hidl android.hardware.keymaster@4.1::IKeymasterDevice/default registered'
else
    km_svc=j706f-keymaster
    km_reg='hidl android.hardware.keymaster@4.0::IKeymasterDevice/default registered'
fi
if [ "$PROFILE_ID" = row_a11_s630601 ]; then
    echo 'J706F: verified read-only ROW security stack'
else
    echo "J706F: verified read-only security stack ($PROFILE_ID)"
fi
test "$1" = start || exit 0
trap stop_all EXIT
ssd_bytes=$(blockdev --getsize64 /dev/block/by-name/ssd)
test "$ssd_bytes" -gt 0 && test "$ssd_bytes" -le 65536 && test $((ssd_bytes % 4096)) -eq 0 || fail 'unexpected ssd size'
rm -f /tmp/j706f-ssd.img /tmp/j706f-ssd.sha256
dd if=/dev/block/by-name/ssd of=/tmp/j706f-ssd.img bs=4096 count=$((ssd_bytes / 4096)) 2>/dev/null
chmod 0600 /tmp/j706f-ssd.img
sha256sum /tmp/j706f-ssd.img >/tmp/j706f-ssd.sha256
chown system:drmrpc /dev/qseecom && chmod 0660 /dev/qseecom
chown system:system /dev/ion && chmod 0664 /dev/ion
chown system:system /dev/0:0:0:49476 && chmod 0600 /dev/0:0:0:49476
setprop vendor.sys.listeners.registered "" || fail 'cannot clear QSEECom listener state'
test "$(getprop vendor.sys.listeners.registered)" != true || fail 'stale QSEECom listener state'
start j706f-qseecomd
ready=0
for n in $(seq 1 100); do
    test "$(getprop init.svc.j706f-qseecomd)" = running || fail 'service failed: j706f-qseecomd'
    if [ "$(getprop vendor.sys.listeners.registered)" = true ]; then
        ready=1
        break
    fi
    short_sleep
done
test "$ready" = 1 || fail 'QSEECom listeners not registered'
for name in j706f-qsee "$km_svc" j706f-gatekeeper; do
    start "$name"
done
services_ready=0
for n in $(seq 1 20); do
    services_ready=1
    for name in j706f-qsee "$km_svc" j706f-gatekeeper; do
        if [ "$(getprop init.svc.$name)" != running ]; then
            services_ready=0
        fi
    done
    [ "$services_ready" = 1 ] && break
    short_sleep
done
if [ "$services_ready" != 1 ]; then
    for name in j706f-qsee "$km_svc" j706f-gatekeeper; do
        test "$(getprop init.svc.$name)" = running || fail "service failed: $name"
    done
    fail 'security services failed to start'
fi
for n in $(seq 1 100); do
    timeout 10 j706f-fbe --status >/tmp/j706f-hal-status
    if grep -Fxq "$km_reg" /tmp/j706f-hal-status &&
       grep -Fxq 'hidl android.hardware.gatekeeper@1.0::IGatekeeper/default registered' /tmp/j706f-hal-status; then
        timeout 10 j706f-fbe --check-hardware || fail 'hardware auth check failed'
        cat /tmp/j706f-hal-status
        trap - EXIT
        exit 0
    fi
    short_sleep
done
fail 'HAL registration incomplete'
