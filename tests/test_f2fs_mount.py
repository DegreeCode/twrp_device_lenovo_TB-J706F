"""Read-only F2FS admission, mount and automatic unlock checks, without a device."""

from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
import zlib

from test_helpers import ROOT, compile_cpp, get_cached_profile_tool
import verify_source


HELPER = ROOT / "recovery/root/j706f-data.sh"
OPTS = "ro,inlinecrypt,nodiscard,background_gc=off"
MAGIC = 0xF2F52010


def checkpoint(version, flags, offset=4092, count=6):
    page = bytearray(4096)
    struct.pack_into("<Q", page, 0, version)
    struct.pack_into("<II", page, 132, flags, count)
    struct.pack_into("<I", page, 164, offset)
    crc = zlib.crc32(page[:offset] + page[offset + 4:], MAGIC ^ 0xFFFFFFFF)
    struct.pack_into("<I", page, offset, crc ^ 0xFFFFFFFF)
    return page


class F2fsMountTest(unittest.TestCase):
    def test_checkpoint_selection_and_integrity(self):
        with tempfile.TemporaryDirectory() as temp:
            probe = Path(temp) / "probe"
            compile_cpp(r"""
#include "F2fsCheckpoint.h"
#include <fcntl.h>
#include <sys/stat.h>
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    int fd = open(argv[1], O_RDONLY);
    struct stat st{};
    if (fd < 0 || fstat(fd, &st)) return 2;
    bool ok = j706f::f2fs::cleanSingleDevice(fd, st.st_size);
    close(fd);
    return ok ? 0 : 1;
}
""", probe)
            image = Path(temp) / "test.img"
            sb = bytearray(4096)
            struct.pack_into("<I", sb, 1024, MAGIC)
            struct.pack_into("<II", sb, 1024 + 16, 12, 9)
            struct.pack_into("<Q", sb, 1024 + 36, 4096)
            struct.pack_into("<I", sb, 1024 + 76, 512)
            clean = checkpoint(9, 0x85)
            dirty = checkpoint(8, 0x44)
            bad_crc = clean.copy()
            bad_crc[32] ^= 1
            multi = sb.copy()
            multi[1024 + 2201] = 1

            def check(a, b, expected, first=sb, second=sb, tail=None):
                with image.open("wb") as f:
                    f.truncate(4096 * 4096)
                    f.write(first + second)
                    for block, data in ((512, a), (517, a), (1024, b),
                                        (1029, b if tail is None else tail)):
                        f.seek(block * 4096)
                        f.write(data)
                self.assertEqual(subprocess.run([probe, image]).returncode, 0 if expected else 1)

            check(clean, dirty, True)
            check(dirty, clean, True)
            check(clean, checkpoint(10, 0x405, 192), True)
            check(checkpoint(2**64 - 1, 0x44), checkpoint(0, 1), True)
            check(clean, checkpoint(9, 0x44), False)
            check(dirty, bad_crc, False)
            check(clean, bad_crc, False)
            check(dirty, clean, False, tail=dirty)
            check(dirty, checkpoint(9, 1, count=513), False)
            check(dirty, clean, False, second=multi)
            check(dirty, clean, False, first=multi, second=multi)
            for flags in (0x44, 0x03, 0x09, 0x11, 0x801, 0x1001, 0x2001, 0x4001, 0x8001):
                with self.subTest(flags=flags):
                    check(clean, checkpoint(10, flags), False)

    def test_session_fails_closed_before_decryption(self):
        # Only test doubles can run. No real Android tools or mount syscalls.
        script = HELPER.read_text().replace("/proc/mounts", "mounts").replace(
            "/proc/self/mountinfo", "mountinfo").replace("/tmp/j706f-", "./j706f-")
        script = script.replace("! -d /data/media/0", "! -d media")
        commands = {
            "id": "echo 0",
            "getprop": 'case "$1" in ro.boot.slot_suffix) echo _a;; init.svc.recovery) echo running;; esac',
            "uname": 'if [ "$FAIL" = kernel ]; then echo unknown; else echo 4.14.190-perf+; fi',
            "readlink": 'if [ "$FAIL" = alias ]; then echo /dev/block/loop0; else echo /dev/block/sda15; fi',
            "cat": 'case "$1" in */dev) echo 8:15;; */ro) echo 1;; *) exit 2;; esac',
            "blockdev": """
                if { [ "$FAIL" = before ] && [ -e started ]; } ||
                   { [ "$FAIL" = after ] && [ -e mounted ]; }; then echo 0; else echo 1; fi
            """,
            "j706f-profile": """
                if [ "$1" = --check-f2fs ]; then
                    echo check >> calls
                    test "$FAIL" != dirty
                else
                    echo DATA_FS="$FS"
                    echo DATA_MOUNT_OPTS="$OPTS"
                    echo UNLOCK_SUPPORTED=1
                fi
            """,
            "sh": 'echo "$2" >>calls; : >started',
            "stat": 'echo tmpfs',
            "mkdir": 'case "$*" in *j706f-*) /bin/mkdir "$@";; esac',
            "j706f-fbe": 'test "$1" = --unmount-vendor; : >mounts',
            "mount": """
                echo "$*" >>calls
                case "$1" in
                    --bind) echo "disk /sdcard none ro" >>mounts; exit 0;;
                    -o) exit 0;;
                esac
                test "$FAIL" != mount
                : >mounted
                echo "disk /data $FS ro" >>mounts
            """,
            "umount": 'echo "umount $1" >>calls; : >mounts',
            "j706f-decrypt": """
                echo "$1" >>calls
                echo "unlocked fixture ref=abcd"
                if [ "$1" = --de ]; then echo "unlocked fixture ref=efab"; fi
                if [ "$FAIL" = auto ]; then echo lock_type=none; else echo lock_type=password; fi
            """,
        }
        good = "20 1 8:15 / /data ro,relatime - f2fs disk " + OPTS
        cases = {
            "ok": good, "auto": good, "dirty": good, "alias": good, "before": good, "after": good,
            "mount": good, "kernel": good, "missing": "", "duplicate": good + "\n" + good,
            "wrong-device": good.replace("8:15", "7:1"),
            "rw": good.replace("ro,relatime", "rw,relatime"),
            "rw-super": good.replace("disk ro", "disk rw"),
            "gc": good.replace("gc=off", "gc=on"),
            "discard": good.replace("nodiscard", "discard"),
            "recovery": good + ",norecovery",
            "no-ice": good.replace(",inlinecrypt", ""),
            "legacy": good, "wrong-fs": good,
            "ext4": "20 1 8:15 / /data ro,relatime - ext4 disk ro,norecovery",
            "plain": good.replace(",inlinecrypt", ""),
        }
        for fail, info in cases.items():
            with self.subTest(fail=fail), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                (base / "media").mkdir()
                for name in ("awk", "head", "sed", "rm", "rmdir", "timeout"):
                    (base / name).symlink_to(shutil.which(name))
                for name, body in commands.items():
                    path = base / name
                    path.write_text("#!/bin/sh\nset -eu\n" + body + "\n")
                    path.chmod(0o700)
                (base / "mountinfo").write_text(info + "\n")
                (base / "mounts").write_text("vendor /vendor ext4 ro\n")
                fs = "ext4" if fail in ("ext4", "wrong-fs") else "f2fs"
                opts = {"legacy": "ro,inlinecrypt,disable_roll_forward", "ext4": "ro,noload",
                        "plain": OPTS.replace(",inlinecrypt", "")}.get(fail, OPTS)
                run = subprocess.run(["/bin/sh", "-c", script, "helper", "de-init"],
                                     cwd=base, text=True, capture_output=True, timeout=4,
                                     env=dict(PATH=tmp, FS=fs, OPTS=opts, FAIL=fail))
                calls = (base / "calls").read_text().splitlines()
                success = fail in ("ok", "ext4", "plain", "auto")
                self.assertEqual(run.returncode == 0, success, run.stderr)
                self.assertEqual("--de" in calls, success)
                self.assertEqual("--ce-default" in calls, fail == "auto")
                if fail == "auto":
                    self.assertLess(calls.index("--de"), calls.index("--ce-default"))
                    self.assertNotIn("ref=", run.stdout + run.stderr)
                    self.assertIn("-o remount,ro,bind /sdcard", calls)
                    self.assertEqual((base / "j706f-lock-type").read_text(), "unlocked\n")
                mounts = [c for c in calls if c.startswith("-t ")]
                if fail in ("dirty", "before", "alias", "kernel", "legacy", "wrong-fs"):
                    self.assertFalse(mounts)
                else:
                    self.assertEqual(mounts, [f"-t {fs} -o {opts} /dev/block/by-name/userdata /data"])
                if not success:
                    self.assertIn("stop", calls)
                    if (base / "mounted").exists():
                        self.assertIn("umount /data", calls)

    def test_image_mount_guards(self):
        profile = get_cached_profile_tool().read_bytes()
        files = {"system/bin/j706f-profile": profile, "system/etc/j706f-data.sh": HELPER.read_bytes()}
        verify_source.check_data_mount(files, "v1.1.6")
        with self.assertRaises(ValueError):
            verify_source.check_data_mount({**files, "j706f-data.sh": b"old helper"}, "v1.1.6")
        for path, marker in (("system/bin/j706f-profile", OPTS.encode()),
                             ("system/bin/j706f-profile", b"--check-f2fs"),
                             ("system/etc/j706f-data.sh", b"--check-f2fs")):
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                verify_source.check_data_mount({**files, path: files[path].replace(marker, b"")}, "v1.1.6")
