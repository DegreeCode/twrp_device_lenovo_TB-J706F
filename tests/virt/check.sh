#!/system/bin/sh
exec >/dev/console 2>&1
set -eu
finish() {
    if [ ! -e /tmp/passed ]; then tail -80 /tmp/recovery.log; fi
    echo o >/proc/sysrq-trigger
}
trap finish EXIT
grep -q 'androidboot.serialno=lab' /proc/cmdline
if [ -f /omit-misc ] || [ -f /omit-persist ] || [ -f /omit-ssd ] || [ -f /duplicate-ssd ]; then
    missing=misc
    if [ -f /omit-ssd ] || [ -f /duplicate-ssd ]; then missing=ssd; fi
    if [ -f /omit-persist ]; then missing=persist; fi
    for i in $(seq 1 30); do
        if grep -q 'Failing out of recovery due to partition protection' /tmp/recovery.log; then break; fi
        sleep 1
    done
    grep -m1 "Starting TWRP" /tmp/recovery.log
    grep -m1 "J706F: cannot protect $missing" /tmp/recovery.log
    grep -m1 'Failing out of recovery due to partition protection' /tmp/recovery.log
    if grep -q "Set page: 'main2'" /tmp/recovery.log; then exit 1; fi
    sha256sum -c /tmp/before
    if [ -f /duplicate-ssd ]; then
        echo 'PASS refused duplicate partition mapping'
    else
        echo 'PASS refused incomplete partition map'
    fi
    touch /tmp/passed
    echo 'LAB PASS'
    exit 0
fi
for i in $(seq 1 45); do
    if grep -q "Set page: 'main2'" /tmp/recovery.log; then break; fi
    sleep 1
done
grep -m1 'Starting TWRP' /tmp/recovery.log
grep -q "Set page: 'main2'" /tmp/recovery.log
health_pid=
case "$(getprop ro.twrp.version)" in
    *-J706F-beta1-[56789]*|*-J706F-beta1-1[01]*|*-J706F-beta[2-9]-*|*-J706F-v[1-9].*)
        test "$(getprop hwservicemanager.ready)" = true
        test "$(getprop init.svc.health-hal-2-1)" = running
        health_pid=$(getprop init.svc_debug_pid.health-hal-2-1)
        test -n "$health_pid"
        ;;
esac
if [ -f /image-probe.sh ]; then
    timeout 30 twrp changepage=lab_images
    for i in $(seq 1 80); do
        if [ "$(getprop lab.image.done)" = 1 ]; then break; fi
        sleep 1
    done
    test "$(getprop lab.image.done)" = 1
    test "$(wc -l </tmp/image-results)" = 8
    n=0
    for case in recovery both short sparse overflow nodigest changed; do
        n=$((n+1))
        test "$(getprop lab.image.$case)" = 1
        sed -n "${n}p" /tmp/image-results | cmp - /tmp/initial-target
        echo "PASS rejected image $case"
    done
    test "$(getprop lab.image.valid)" = 0
    cmp /tmp/j706f-lab/boot.img /tmp/j706f-lab/candidate.img
    test "$(blockdev --getro /dev/block/by-name/boot_a)" = 1
    sha256sum -c /tmp/before
    echo 'PASS valid image staged in RAM only'
    touch /tmp/passed
    echo 'LAB PASS'
    exit 0
fi
if [ -e /ui-target ]; then
    timeout 30 twrp changepage=lab_slot
    for i in $(seq 1 30); do
        if [ -n "$(getprop lab.slot.result)" ]; then break; fi
        sleep 1
    done
    target=$(cat /ui-target)
    before=$(getprop lab.slot.before)
    result=$(getprop lab.slot.result)
    echo "Slot UI before=$before target=$target result=$result"
    grep -q "Set page: 'action_complete'" /tmp/recovery.log
    test "$(grep -c "Setting active slot $target" /tmp/recovery.log)" = 1
    test "_$(echo "$before" | tr AB ab)" = "$(getprop ro.boot.slot_suffix)"
    if [ -e /mock-lun ] || [ -e /empty-target ]; then
        test "$result" = "$before:1:failed"
        cmp /gpt-initial /tmp/j706f-gpt
        if [ -e /mock-lun ]; then cmp /gpt-initial /tmp/mock-lun; fi
        echo 'PASS slot UI reported failure and kept the original slot'
    else
        test "$result" = "$target:0:successful"
        cmp /gpt-switched /tmp/j706f-gpt
        echo 'PASS slot UI reported success and selected the target'
    fi
    sha256sum -c /tmp/before
    touch /tmp/passed
    echo 'LAB PASS'
    exit 0
fi
timeout 20 twrp cmd "echo ready >/tmp/probe"
test "$(cat /tmp/probe)" = ready
test "$(wc -l </tmp/before)" = 33
cd /dev/block/by-name
for part in boot_a boot_b recovery_a recovery_b dtbo_a dtbo_b vbmeta_a vbmeta_b vbmeta_system_a vbmeta_system_b metadata userdata misc super persist \
    ssd keystore frp fpinfo lenovocust lenovoraw cdt ddr devinfo dip spunvm limits uefivarstore secdata modemst1 modemst2 fsg fsc; do
    test "$(blockdev --getro "$part")" = 1
done
test "$(blockdev --getro /dev/block/loop2)" = 0
grep -q 'J706F: internal block devices protected' /tmp/recovery.log
grep -q 'J706F: preserving block read-only flags' /tmp/recovery.log
echo 'PASS protected 33 internal devices; scratch storage remains writable'
for part in boot_a boot_b super persist ssd keystore frp secdata modemst1; do
    if printf 'BAD' | dd of="$part" conv=notrunc 2>/tmp/rejection; then exit 1; fi
    cat /tmp/rejection
done
test "$(blockdev --getro persist)" = 1
grep " /tmp/disk-persist$" /tmp/before | sha256sum -c -
echo 'PASS persist rejected writes'
slot=$(getprop ro.boot.slot_suffix)
test "$(readlink -f boot)" = "$(readlink -f boot$slot)"
for name in system system_ext product vendor; do
    link=$(readlink -f "/dev/block/mapper/$name$slot")
    test -b "$link"
    test "$(cat /sys/class/block/${link##*/}/dm/name)" = "$name$slot"
    test "$(blockdev --getro "$link")" = 1
done
echo "PASS active slot $slot and four read-only logical partitions"
cd /
if [ -f /fscrypt.sh ]; then
    sh /fscrypt.sh
fi
if [ -f /isolation.sh ]; then
    sh /isolation.sh
elif [ -f /fscrypt.sh ]; then
    : # standalone encryption test
elif [ -f /super-test.sh ]; then
    sh /super-test.sh
elif [ -f /media.sh ]; then
    sh /media.sh
elif [ -f /policy.sh ]; then
    . /policy.sh
elif [ -f /io-test.sh ]; then
    sh /io-test.sh
else
    if [ -f /slot-test.sh ]; then sh /slot-test.sh; fi
    . /backup.sh
    . /restore.sh
    . /ota.sh
    . /zip.sh
fi
for part in boot_a boot_b recovery_a recovery_b dtbo_a dtbo_b vbmeta_a vbmeta_b vbmeta_system_a vbmeta_system_b metadata userdata misc super persist \
    ssd keystore frp fpinfo lenovocust lenovoraw cdt ddr devinfo dip spunvm limits uefivarstore secdata modemst1 modemst2 fsg fsc; do
    test "$(blockdev --getro /dev/block/by-name/$part)" = 1
done
echo 'PASS all 33 internal devices stayed read-only'
sha256sum -c /tmp/before
if [ -n "$health_pid" ]; then
    test "$(getprop init.svc.health-hal-2-1)" = running
    test "$(getprop init.svc_debug_pid.health-hal-2-1)" = "$health_pid"
    echo 'PASS Health HAL started automatically and stayed running'
fi
touch /tmp/passed
echo 'LAB PASS'
