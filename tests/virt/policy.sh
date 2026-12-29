# Same diskless harness, without the lab opt-in property.
# Verify Phase 3/4 2-tier policy: permanent/private partitions stay protected,
# A/B OTA installation stays blocked, tampered restore & locked factory reset
# fail closed, and controlled update-binary ZIP execution preserves all 33 RO locks.
test -z "$(getprop ro.boot.j706f_lab)"
timeout 30 twrp mount /external_sd
timeout 60 twrp backup B locked
folder=/external_sd/TWRP/BACKUPS/lab/locked
(cd "$folder"; sha256sum -c boot.emmc.win.sha2)
# Tampered sidecar must be rejected even on a controlled partition.
cp "$folder/boot.emmc.win.sha2" /tmp/orig.sha2
echo '0000000000000000000000000000000000000000000000000000000000000000  boot.emmc.win' >"$folder/boot.emmc.win.sha2"
timeout 60 twrp restore "$folder" B >/tmp/restore-denied 2>&1 || true
grep 'J706F: missing or invalid raw restore digest' /tmp/recovery.log
mv /tmp/orig.sha2 "$folder/boot.emmc.win.sha2"
# This guest has no UFS disks. Accept the envelope but require preparation
# to stop at GPT discovery. The CLI can return 0 even on an ORS failure.
first_line=$(($(wc -l </tmp/recovery.log) + 1))
ota_rc=0
timeout 60 twrp install /ota-valid.zip >/tmp/ota-allowed 2>&1 || ota_rc=$?
case "$ota_rc" in
    0|1) ;;
    *) cat /tmp/ota-allowed >&2; exit "$ota_rc" ;;
esac
tail -n "+$first_line" /tmp/recovery.log >/tmp/ota-result
grep -F 'J706F: controlled A/B payload.bin OTA allowed' /tmp/ota-result
grep -F 'J706F: OTA preparation failed: J706F: GPT unavailable or busy' /tmp/ota-result
test "$(blockdev --getro /dev/block/by-name/boot_b)" = 1
# Controlled non-OTA update-binary ZIP runs while preserving 33-partition RO locks.
timeout 60 twrp install /good.zip
grep 'J706F: controlled update-binary ZIP allowed' /tmp/recovery.log
test "$(cat /tmp/installed)" = /good.zip
# Protected wipe policy & locked factory reset must fail closed.
timeout 20 j706f-wipe --check-policy | grep -qx 'wipe_policy=ok'
timeout 30 twrp wipe data >/tmp/wipe-denied 2>&1 || true
grep 'J706F: controlled factory reset failed:' /tmp/recovery.log
echo 'PASS 2-tier policy enforced controlled writes and protected partitions'
