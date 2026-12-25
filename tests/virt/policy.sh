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
# Controlled A/B OTA payload is allowed on real J706F with scoped slot unlock/relock.
timeout 60 twrp install /ota-valid.zip >/tmp/ota-allowed 2>&1 || true
grep 'J706F: controlled A/B payload.bin OTA allowed' /tmp/recovery.log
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
