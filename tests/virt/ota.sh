# A successful envelope check still must not run the updater.
test ! -e /tmp/installed
test ! -e /tmp/attempted
for name in foreign incremental serial downgrade mixed wipe duplicate compressed truncated corrupt badmeta missing valid; do
    case "$name" in
        foreign) reason='OTA device mismatch';;
        incremental|serial) reason='OTA requires installed device state';;
        downgrade|mixed|wipe|duplicate|missing) reason='unsupported OTA package layout';;
        valid) reason='OTA envelope verified, installation disabled';;
        *) reason='invalid OTA payload';;
    esac
    n=$(grep -c "J706F: $reason" /tmp/recovery.log || true)
    timeout 45 twrp install "/ota-$name.zip" >/tmp/install-test 2>&1 || true
    test "$(grep -c "J706F: $reason" /tmp/recovery.log)" -gt "$n"
    test ! -e /tmp/installed
    test ! -e /tmp/attempted
    echo "PASS read-only OTA $name"
done
