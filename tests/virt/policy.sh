# Same diskless harness, without the lab opt-in property.
test -z "$(getprop ro.boot.j706f_lab)"
timeout 30 twrp mount /external_sd
timeout 60 twrp backup B locked
folder=/external_sd/TWRP/BACKUPS/lab/locked
(cd "$folder"; sha256sum -c boot.emmc.win.sha2)
timeout 60 twrp restore "$folder" B >/tmp/restore-denied 2>&1 || true
grep 'J706F: restore destination denied' /tmp/recovery.log
timeout 60 twrp install /good.zip >/tmp/install-denied 2>&1 || true
grep 'J706F: ZIP installation blocked by read-only policy' /tmp/recovery.log
test ! -e /tmp/installed
test ! -e /tmp/attempted
echo 'PASS default policy refused restore and updater execution'
