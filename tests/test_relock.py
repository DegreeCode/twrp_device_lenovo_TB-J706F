"""Relock state transitions. Host tests use simulated ioctls and mock mount calls."""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_helpers import PATCH, ROOT, compile_cpp, patch_live_text


class RelockTest(unittest.TestCase):
    def run_cpp(self, source):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / 'test'
            compile_cpp(source, binary)
            return subprocess.run([binary], check=True, capture_output=True, text=True,
                                  timeout=5).stderr

    def test_removal_requires_confirmed_absence(self):
        log = self.run_cpp(r"""
#include <cassert>
#include <sys/ioctl.h>
#include <linux/fscrypt.h>
#include <unistd.h>
#include <cerrno>
static int scenario, queries, removals;
static int operation(int fd, unsigned long request, void* data) {
    assert(fd == 33);
    if (request == FS_IOC_GET_ENCRYPTION_KEY_STATUS) {
        auto* a = static_cast<fscrypt_get_key_status_arg*>(data);
        assert(a->key_spec.u.descriptor[0] == 17);
        ++queries;
        if (scenario == 5) { errno = EIO; return -1; }
        a->status = FSCRYPT_KEY_STATUS_PRESENT;
        if (scenario == 0 || ((scenario == 1 || scenario == 2) && removals))
            a->status = FSCRYPT_KEY_STATUS_ABSENT;
        if (scenario == 3 || scenario == 4)
            a->status = scenario == 3 && queries >= 4 ? FSCRYPT_KEY_STATUS_ABSENT
                                                      : FSCRYPT_KEY_STATUS_INCOMPLETELY_REMOVED;
        return 0;
    }
    assert(request == FS_IOC_REMOVE_ENCRYPTION_KEY);
    auto* a = static_cast<fscrypt_remove_key_arg*>(data);
    assert(a->key_spec.u.descriptor[0] == 17);
    ++removals;
    if (scenario == 2 || scenario == 7) { errno = ENOKEY; return -1; }
    if (scenario == 3 || scenario == 4)
        a->removal_status_flags = FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY;
    if (scenario == 6)
        a->removal_status_flags = FSCRYPT_KEY_REMOVAL_STATUS_FLAG_OTHER_USERS;
    return 0;
}
#define ioctl operation
#define usleep(x) ((void)0)
#include "FbeKeyRemoval.h"
int main() {
    fscrypt_key_specifier key{};
    key.type = FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR;
    key.u.descriptor[0] = 17;
    for (scenario = 0; scenario <= 8; ++scenario) {
        queries = removals = 0;
        assert(j706f::evictAndVerify(33, key) == (scenario <= 3));
        assert(queries >= 1 && queries <= 11 && removals <= 10);
        if (scenario == 0 || scenario == 5) assert(removals == 0);
        if (scenario == 2) assert(queries == 2 && removals == 1);
        if (scenario == 3) assert(queries == 4 && removals == 3);
        if (scenario == 6) assert(removals == 1);
    }
}
""")
        self.assertIn('key still in use', log)
        self.assertNotIn('ref=', log)

    def test_vendor_diagnostics_and_bounded_retry(self):
        log = self.run_cpp(r"""
#include <cassert>
#include <cerrno>
#include <cstring>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/mount.h>
#include <unistd.h>
static int rc, attempts, release;
static bool writable;
static int fakeStat(const char* path, struct stat* st) {
    assert(!strcmp(path, "/vendor"));
    st->st_mode = S_IFDIR;
    st->st_dev = 99001;
    return 0;
}
static int fakeFs(const char*, struct statvfs* v) {
    v->f_flag = writable ? 0 : ST_RDONLY;
    return 0;
}
static int fakeUmount(const char* path, int flags) {
    assert(!strcmp(path, "/vendor") && flags == 0);
    if (++attempts == release) return 0;
    errno = rc;
    return -1;
}
#define lstat(path,st) fakeStat(path,st)
#define statvfs(path,st) fakeFs(path,st)
#define umount2 fakeUmount
#define usleep(x) ((void)0)
#include <dirent.h>
#define opendir(x) (static_cast<DIR*>(nullptr))
#include "VendorUnmount.h"
int main() {
    assert(!j706f::vendor::unmountChecked(99002) && !attempts);
    writable = true;
    assert(!j706f::vendor::unmountChecked(99001) && !attempts);
    writable = false;
    rc = EBUSY;
    release = 3;
    assert(j706f::vendor::unmountChecked(99001) && attempts == 3);
    attempts = release = 0;
    assert(!j706f::vendor::unmountChecked(99001) && attempts == 6);
    attempts = 0;
    rc = EPERM;
    assert(!j706f::vendor::unmountChecked(99001) && attempts == 1);
}
""")
        self.assertIn('attempt=6 errno=16', log)
        self.assertIn('attempt=1 errno=1 (', log)
        self.assertNotIn('/proc/', log)

    def test_security_stop_waits_for_init(self):
        script = (ROOT / 'recovery/etc/j706f-security.sh').read_text()
        script = script.replace('/tmp/j706f-', './mock-').replace('/dev/', './mock-dev/')
        for failure in (False, True):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                (base / 'rm').symlink_to(shutil.which('rm'))
                for name, body in {
                    'stop': 'echo "$1" >>stops',
                    'getprop': """
                        case "$1" in
                            init.svc.j706f-qseecomd)
                                if [ "$BUSY" = 1 ] || [ ! -e waited ]; then echo running
                                else echo stopped; fi ;;
                            init.svc.j706f-keymaster-41) echo "" ;;
                            *) echo stopped ;;
                        esac
                    """,
                    'sleep': ': >waited',
                }.items():
                    f = base / name
                    f.write_text('#!/bin/sh\n' + body + '\n')
                    f.chmod(0o700)
                copy = base / 'mock-ssd.img'
                copy.touch()
                result = subprocess.run(['/bin/sh', '-c', script, 'security.sh', 'stop'],
                                        cwd=base, env=dict(PATH=tmp, BUSY=str(int(failure))),
                                        text=True, capture_output=True, timeout=4)
                self.assertEqual(result.returncode != 0, failure)
                self.assertEqual(copy.exists(), failure)
                self.assertTrue((base / 'waited').exists())
                self.assertEqual((base / 'stops').read_text(), 'j706f-qseecomd\n')

    def test_listener_state_must_clear_before_start(self):
        script = (ROOT / "recovery/etc/j706f-security.sh").read_text()
        start = script.index("setprop vendor.sys.listeners.registered")
        gate = script[start:script.index("ready=0", start)]
        stubs = """
            set -eu
            fail() { echo "$*" >&2; exit 1; }
            setprop() {
                test "$1" = vendor.sys.listeners.registered && test "$2" = "" &&
                    test "$MODE" != failure
            }
            getprop() {
                test "$1" = vendor.sys.listeners.registered
                if [ "$MODE" = stale ]; then echo true; fi
            }
            start() { echo "$1"; }
        """
        for mode, error in (("failure", "cannot clear"), ("stale", "stale QSEECom"), ("ok", "")):
            with self.subTest(mode=mode):
                result = subprocess.run(["/bin/sh", "-c", stubs + gate],
                                        env={"PATH": "", "MODE": mode}, text=True,
                                        capture_output=True, timeout=3)
                self.assertEqual(result.returncode, int(bool(error)))
                self.assertIn(error, result.stderr)
                self.assertEqual(result.stdout.strip(), "" if error else "j706f-qseecomd")

    def test_internal_storage_does_not_pin_inodes(self):
        branch = patch_live_text('if (strcmp(getPath(), "/sdcard")', "inotify_fd = inotify_init()")
        self.assertRegex(" ".join(branch.split()),
                         r'if \(strcmp\(getPath\(\), "/sdcard"\) == 0\) \{ '
                         r'MTPI\("J706F: internal MTP storage without inode watches\\n"\); '
                         r'\} else if \(use_mutex\)')
        self.assertIn('if (inotify_fd >= 0) addInotify(tree);', PATCH)
        self.assertIn('if (read_count == 0) _exit(0);', PATCH)
        self.assertIn('J706F_MTP_STOPPED', PATCH)
