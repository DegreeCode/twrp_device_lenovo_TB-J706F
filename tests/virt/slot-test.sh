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
    _a) current=a; other=b;;
    _b) current=b; other=a;;
    *) exit 1;;
esac
model=/tmp/j706f-gpt
cmp /gpt-initial "$model"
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
