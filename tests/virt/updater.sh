#!/system/bin/sh
set -eu
grep -q 'androidboot.serialno=lab' /proc/cmdline
grep -q ' /tmp tmpfs ' /proc/mounts
if [ "$3" = /fail.zip ]; then
    touch /tmp/attempted
    exit 7
fi
printf '%s\n' "$3" >> /tmp/installed
