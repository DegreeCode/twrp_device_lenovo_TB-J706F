#!/system/bin/sh
# No devices are passed through to this VM. All partitions use RAM files.
exec >/dev/console 2>&1
set -eu
grep -q 'androidboot.serialno=lab' /proc/cmdline
grep -q ' /tmp tmpfs ' /proc/mounts
if [ -f /slot-test.sh ]; then cp /gpt-initial /tmp/j706f-gpt; fi
mkdir -p /dev/block/by-name
ln -s /dev/block /dev/block/bootdevice
losetup /dev/block/loop2 /storage.img
i=0
for part in boot_a boot_b recovery_a recovery_b dtbo_a dtbo_b vbmeta_a vbmeta_b vbmeta_system_a vbmeta_system_b metadata userdata misc super persist \
    ssd keystore frp fpinfo lenovocust lenovoraw cdt ddr devinfo dip spunvm limits uefivarstore secdata modemst1 modemst2 fsg fsc; do
    # Reserve loop15 for the mock boot LUN.
    if [ "$i" = 15 ]; then i=16; fi
    # The encryption test owns loop18.
    if [ "$i" = 18 ]; then i=19; fi
    if [ -f "/omit-$part" ]; then i=$((i+1)); continue; fi
    if [ "$i" = 2 ]; then i=3; fi
    dev=/dev/block/loop$i
    if [ ! -b "$dev" ]; then mknod "$dev" b 7 "$i"; fi
    if [ "$part" = super ]; then
        src=/super.img
    else
        src=/tmp/disk-$part
        size=65536
        case "$part" in boot_*|recovery_*) size=4194304;; esac
        printf 'ANDROID!J706F-guest-%s' "$part" > "$src"
        if [ -f "/$part.img" ]; then cp "/$part.img" "$src"; fi
        truncate -s "$size" "$src"
    fi
    losetup "$dev" "$src"
    ln -s "$dev" /dev/block/by-name/"$part"
    test "$(blockdev --getro "$dev")" = 0
    sha256sum "$src" >>/tmp/before
    i=$((i+1))
done
if [ -f /duplicate-ssd ]; then
    ln -sf /dev/block/by-name/persist /dev/block/by-name/ssd
    test "$(readlink -f /dev/block/by-name/ssd)" = /dev/block/loop16
fi
if [ -f /io-test.sh ]; then
    mapped=$(/io-fault create)
    for i in $(seq 1 10); do
        if [ -b "$mapped" ]; then break; fi
        sleep 1
    done
    test -b "$mapped"
    test "$(cat /sys/class/block/${mapped##*/}/dm/name)" = lab-boot
    ln -sf "$mapped" /dev/block/by-name/boot_a
fi
if [ -f /mock-lun ]; then
    cp /gpt-initial /tmp/mock-lun
    losetup /dev/block/loop15 /tmp/mock-lun
    /slot-client sector-size
    ln -s /dev/block/loop15 /dev/block/sde
    test "$(blockdev --getss /dev/block/sde)" = 4096
fi
if [ -f /image-probe.sh ]; then
    mkdir -m 700 /tmp/j706f-lab
    truncate -s 4194304 /tmp/j706f-lab/boot.img
    sha256sum /tmp/j706f-lab/boot.img >/tmp/initial-target
fi
echo 'LAB READY'
