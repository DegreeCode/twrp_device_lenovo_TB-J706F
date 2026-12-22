#!/system/bin/sh
set -eu
test "$(getprop ro.boot.j706f_lab)" = 1
test "$(getprop ro.boot.serialno)" = lab
grep -q ' /tmp tmpfs ' /proc/mounts
cd /tmp/j706f-lab
cp /boot_a.img candidate.img
truncate -s 4194304 candidate.img
case "$1" in
    short) truncate -s 4096 candidate.img;;
    sparse) printf '\072\377\046\355' | dd of=candidate.img conv=notrunc;;
    overflow) printf '\377\377\377\377' | dd of=candidate.img bs=1 seek=8 conv=notrunc;;
esac
if [ "$1" = nodigest ]; then
    rm candidate.img.sha2
else
    sha256sum candidate.img >candidate.img.sha2
fi
if [ "$1" = changed ]; then
    printf 'changed' | dd of=candidate.img bs=1 seek=65536 conv=notrunc
fi
