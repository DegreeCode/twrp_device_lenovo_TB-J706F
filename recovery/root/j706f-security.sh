#!/system/bin/sh
# Invoked as root from recovery. The caller mounts vendor read-only.
set -eu
umask 077
fail() { echo "J706F: $*" >&2; exit 1; }
stop_all() {
    for name in j706f-gatekeeper j706f-keymaster j706f-qsee; do
        stop "$name" || true
    done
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
test "$(getprop ro.boot.slot_suffix)" = _a || fail 'unsupported slot'
test "$(getprop hwservicemanager.ready)" = true || fail 'hwservicemanager unavailable'
timeout 15 j706f-fbe --status >/dev/null || fail 'isolation check failed'
for p in boot_a boot_b recovery_a recovery_b dtbo_a dtbo_b vbmeta_a vbmeta_b vbmeta_system_a vbmeta_system_b super metadata userdata misc persist \
    ssd keystore frp fpinfo lenovocust lenovoraw cdt ddr devinfo dip spunvm limits uefivarstore secdata modemst1 modemst2 fsg fsc; do
    test "$(blockdev --getro /dev/block/by-name/$p)" = 1 || fail "unprotected $p"
done
dev=$(readlink -f /dev/block/mapper/vendor_a)
test -b "$dev" && test "$(blockdev --getro "$dev")" = 1 || fail 'vendor block is writable'
test "$(cat /sys/class/block/${dev##*/}/dm/name)" = vendor_a || fail 'unexpected mapping'
mount=$(awk '$2=="/vendor" && $3=="ext4" && $4 ~ /^ro,/ {print $1}' /proc/mounts)
test -n "$mount" && test "$(readlink -f "$mount")" = "$dev" || fail 'vendor is not mounted read-only'
test -c /dev/qseecom || fail 'missing QSEECom driver'
test -c /dev/ion || fail 'missing ION driver'
grep -Fxq 'ro.vendor.build.version.incremental=TB-J706F_USR_S630601_2308281216_Q00067_ROW' /vendor/build.prop || fail 'unexpected ROW version'
sha256sum -c /system/etc/j706f-row.sha256 >/dev/null || fail 'vendor service or library mismatch'
echo 'J706F: verified read-only ROW security stack'
test "$1" = start || exit 0
trap stop_all EXIT
for name in j706f-qsee j706f-keymaster j706f-gatekeeper; do
    start "$name"
    sleep 1
    test "$(getprop init.svc.$name)" = running || fail "service failed: $name"
done
for n in $(seq 1 10); do
    timeout 10 j706f-fbe --status >/tmp/j706f-hal-status
    if grep -Fxq 'hidl android.hardware.keymaster@4.0::IKeymasterDevice/default registered' /tmp/j706f-hal-status &&
       grep -Fxq 'hidl android.hardware.gatekeeper@1.0::IGatekeeper/default registered' /tmp/j706f-hal-status; then
        cat /tmp/j706f-hal-status
        trap - EXIT
        exit 0
    fi
    sleep 1
done
fail 'HAL registration incomplete'
