#!/system/bin/sh
set -eu
test "$(getprop ro.boot.j706f_lab)" = 1
test "$(grep -c 'J706F: ignoring protected data entry' /tmp/recovery.log)" -ge 6
for path in /data /metadata /alias_data /alias_persist /alias_ssd /alias_keystore; do
    timeout 15 twrp mount "$path" >/tmp/mount-test 2>&1 || true
    if grep -q " $path " /proc/mounts; then exit 1; fi
done
for part in metadata userdata persist ssd keystore; do
    test "$(blockdev --getro /dev/block/by-name/$part)" = 1
done
echo 'PASS refused data, metadata and alternate partition names'
timeout 20 j706f-fbe --status >/tmp/fbe-status
cat /tmp/fbe-status
grep -qx 'fscrypt_v2_parser=ready' /tmp/fbe-status
grep -qx 'fscrypt_v1_parser=ready' /tmp/fbe-status
grep -qx 'userdata_access=disabled' /tmp/fbe-status
echo 'PASS FBE prerequisites without mounting private data'
grep -q 'keymaster@4.0::IKeymasterDevice/default ' /tmp/fbe-status
grep -q 'gatekeeper@1.0::IGatekeeper/default ' /tmp/fbe-status
grep -q 'keymint.IKeyMintDevice/default ' /tmp/fbe-status
grep -q 'gatekeeper.IGatekeeper/default ' /tmp/fbe-status
echo 'PASS passive HIDL and AIDL service checks'
# Exercise a conflicting mount with a fresh tmpfs, never the metadata disk.
grep -q 'androidboot.serialno=lab' /proc/cmdline
mkdir -p /metadata
mount -t tmpfs -o size=1m,nodev,nosuid,noexec tmpfs /metadata
if timeout 20 j706f-fbe --status >/tmp/denied 2>&1; then exit 1; fi
grep -q 'storage isolation check failed' /tmp/denied
umount /metadata
timeout 20 j706f-fbe --status | grep -qx 'userdata_access=disabled'
echo 'PASS rejected occupied metadata and recovered after unmount'
for name in android.hardware.gatekeeper@1.0 android.hardware.keymaster@4.0 android.hardware.keymaster@4.1 libion libhidlmemory libxml2; do
    test -s /system/lib64/$name.so
done
test -s /system/etc/j706f-row.sha256
if sha256sum -c /system/etc/j706f-row.sha256 >/tmp/vendor-check 2>&1; then exit 1; fi
echo 'PASS platform ABI present and empty guest vendor rejected'
if sh /system/etc/j706f-security.sh start >/tmp/hal-denied 2>&1; then exit 1; fi
grep -q 'no vendor execution in the lab' /tmp/hal-denied
for name in j706f-qseecomd j706f-qsee j706f-keymaster j706f-gatekeeper; do
    test "$(getprop init.svc.$name)" != running
done
echo 'PASS vendor startup blocked in the diskless guest'
if timeout 20 j706f-fbe --check-hardware >/tmp/unavailable; then exit 1; fi
grep -Fxq 'hardware_auth_services=unavailable' /tmp/unavailable
grep -Fxq 'userdata_access=disabled' /tmp/unavailable
if test -f /lab-gatekeeper; then timeout 45 /lab-gatekeeper; fi
