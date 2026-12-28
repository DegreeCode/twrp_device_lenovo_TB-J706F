#!/system/bin/sh
set -eu
test "$(getprop ro.boot.j706f_lab)" = 1
test "$(getprop ro.boot.serialno)" = lab
if [ -f /mock-lun ]; then
    test "$(readlink /dev/block/sde)" = /dev/block/loop15
    test "$(blockdev --getro /dev/block/sde)" = 0
else
    test ! -e /dev/block/sde
fi
case "$(getprop ro.boot.slot_suffix)" in
    _a) current=a; other=b; index=0;;
    _b) current=b; other=a; index=1;;
    *) exit 1;;
esac
model=/tmp/j706f-gpt
cmp /gpt-initial "$model"
if [ ! -f /mock-lun ]; then
    # Shadow a real dependency on a separate, disposable vendor mount. A
    # vendor-first loader would pin the copy even after the status client exits.
    test "$(stat -f -c %T /tmp)" = tmpfs
    if grep -q ' /vendor ' /proc/mounts; then exit 1; fi
    cp -r /vendor/etc/vintf /tmp/boot-vintf
    mount -t tmpfs tmpfs /vendor
    mkdir -p /vendor/etc /vendor/lib64
    cp -r /tmp/boot-vintf /vendor/etc/vintf
    cp /system/lib64/android.hardware.boot@1.2.so /vendor/lib64/
    mount -t tmpfs -o remount,ro tmpfs /vendor
    grep -q ' /vendor tmpfs ro,' /proc/mounts
    for round in 1 2; do
        timeout 20 j706f-bootctl --status >/tmp/slot-status
        grep -qx "current_slot=$index" /tmp/slot-status
        grep -qx "active_slot=$index" /tmp/slot-status
        if [ "$round" = 1 ]; then
            # Never stop the HAL or wait for idle before testing the unmount.
            umount /vendor
        fi
        for i in $(seq 1 20); do
            if [ "$(getprop init.svc.boot-hal-1-2)" = stopped ]; then break; fi
            sleep 1
        done
        test "$(getprop init.svc.boot-hal-1-2)" = stopped
        cmp /gpt-initial "$model"
    done
    echo 'PASS Boot HAL vendor unmount, idle exit and restart'
fi
setprop fastbootd.protocol tcp
start fastbootd
trap 'getprop | grep -Ei "fastboot|boot-hal|j706f_lab"; stop fastbootd' EXIT
/slot-client getvar:slot-count OKAY2
/slot-client getvar:current-slot OKAY$current
/slot-client set_active:c 'FAILSlot out of range'
reject() {
    /slot-client "set_active:$other" 'FAILUnable to set slot'
    cmp "$1" "$model"
    /slot-client getvar:current-slot OKAY$current
    echo "PASS refused $2 without changing GPT or reported slot"
}
if [ -f /mock-lun ]; then
    reject /gpt-initial read-only-HAL
    cmp /gpt-initial /tmp/mock-lun
elif [ -f /empty-target ]; then
    reject /gpt-initial empty-logical-partitions
else
    for reason in blocked split; do
        cp /gpt-$reason "$model"
        reject /gpt-$reason "$reason"
    done
    cp /gpt-initial "$model"
    for part in boot recovery; do
        link=/dev/block/by-name/${part}_$other
        original=$(readlink "$link")
        ln -sf /dev/block/by-name/misc "$link"
        reject /gpt-initial "invalid-$part-header"
        ln -sf "$original" "$link"
    done
    mkdir "$model.new"
    reject /gpt-initial staging-failure
    rmdir "$model.new"
    /slot-client set_active:$other OKAY
    cmp /gpt-switched "$model"
    /slot-client getvar:current-slot OKAY$other
    test "$(getprop ro.boot.slot_suffix)" = "_$current"
    /slot-client set_active:$current OKAY
    cmp /gpt-initial "$model"
    /slot-client getvar:current-slot OKAY$current
    echo "PASS fastbootd $current -> $other -> $current and both GPT copies"
fi
stop fastbootd
trap - EXIT
