# Only the generated non-flashing updater is executed. Check its effects
# independently because the TWRP CLI may exit zero after an ORS error.
timeout 60 twrp install /bad.zip > /tmp/bad.log 2>&1 || true
test ! -e /tmp/installed
grep -qi 'Error installing zip' /tmp/recovery.log
echo 'PASS malformed ZIP rejected'
timeout 60 twrp install /fail.zip >/tmp/fail.log 2>&1 || true
test -f /tmp/attempted
test ! -e /tmp/installed
grep -i "Updater process ended with ERROR: 7" /tmp/fail.log
echo 'PASS failing updater produced no success marker'
timeout 60 twrp install /good.zip
test "$(cat /tmp/installed)" = /good.zip
echo 'PASS local ZIP updater ran once'
cp /bad.zip /tmp/lab.zip
timeout 80 twrp sideload >/tmp/reject-sideload.log 2>&1 || true
test "$(cat /tmp/installed)" = /good.zip
grep -E 'J706F: sideload install result=[1-9]' /tmp/recovery.log
echo 'PASS malformed sideload rejected'
cp /ota-valid.zip /tmp/lab.zip
n=$(grep -c 'J706F: OTA envelope verified' /tmp/recovery.log)
timeout 80 twrp sideload >/tmp/sideload-ota 2>&1 || true
test "$(grep -c 'J706F: OTA envelope verified' /tmp/recovery.log)" -gt "$n"
test "$(wc -l </tmp/installed)" = 1
echo 'PASS sideload OTA inspected without application'
cp /good.zip /tmp/lab.zip
if test -e /tmp/lab.trace; then rm /tmp/lab.trace; fi
timeout 80 twrp sideload
test "$(wc -l </tmp/installed)" = 2
test "$(tail -1 /tmp/installed)" = /sideload/package.zip
grep -q 'J706F: sideload install result=0' /tmp/recovery.log
cat /tmp/lab.trace
grep -q '^DONEDONE$' /tmp/lab.trace
test "$(grep -c '^[0-9]' /tmp/lab.trace)" -ge 2
test "$(blockdev --getro /dev/block/loop0)" = 1
echo 'PASS mock USB sideload through minadbd FUSE and TWRP, single execution'
