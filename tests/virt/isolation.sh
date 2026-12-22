#!/system/bin/sh
set -eu
test "$(getprop ro.boot.j706f_lab)" = 1
test "$(grep -c 'J706F: ignoring protected data entry' /tmp/recovery.log)" -ge 4
for path in /data /metadata /alias_data /alias_persist; do
    timeout 15 twrp mount "$path" >/tmp/mount-test 2>&1 || true
    if grep -q " $path " /proc/mounts; then exit 1; fi
done
for part in metadata userdata persist; do
    test "$(blockdev --getro /dev/block/by-name/$part)" = 1
done
echo 'PASS refused data, metadata and alternate partition names'
