"""Run the device patch's MTP and USB logic without touching a USB gadget."""

from pathlib import Path
import subprocess
import tempfile
import unittest

from test_helpers import PATCH, ROOT, compile_cpp, patch_live_text
import verify_source


def function(signature):
    """Extract a complete C++ function present in a single patch hunk."""
    return patch_live_text(signature, "\n@@ ").split("\n}", 1)[0] + "\n}\n"


class MtpUsbTest(unittest.TestCase):
    def run_cpp(self, source):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "probe"
            compile_cpp(source, binary)
            subprocess.run([binary], check=True, timeout=10)

    def test_storage_capability_and_upload(self):
        capability = function(" int MtpStorage::getAccessCapability() const {")
        guard = patch_live_text("+\tif (storage->getAccessCapability()", "\t// special case the root")
        self.run_cpp(r"""
#include <cassert>
#include <cstring>
#include <initializer_list>
#define MTPD(...) ((void)0)
enum { MTP_STORAGE_READ_WRITE = 0, MTP_STORAGE_READ_ONLY_WITHOUT_DELETE = 1,
       MTP_RESPONSE_STORE_READ_ONLY = 0x200e };
struct MtpStorage {
    const char* path;
    const char* getPath() const { return path; }
    int getAccessCapability() const;
};
""" + capability + """
int upload(MtpStorage* storage) {
""" + guard + r"""
    return 0;
}
int main() {
    MtpStorage internal{"/sdcard"};
    assert(internal.getAccessCapability() == 1);
    assert(upload(&internal) == 0x200e);
    for (const char* path : {"/external_sd", "/usb-otg", "/sdcard2"}) {
        MtpStorage removable{path};
        assert(removable.getAccessCapability() == 0);
        assert(upload(&removable) == 0);
    }
}
""")

    def test_disconnect_and_reopen(self):
        close_session = function(" MtpResponseCode MtpServer::doCloseSession() {")
        start = function(" int MtpDevHandle::start(bool /* ptp */) {")
        server = patch_live_text("+bool MtpServer::run()", " void MtpServer::sendObjectAdded")
        self.assertLess(server.index("doCloseSession();"), server.rindex("mHandle->close();"))
        loop = patch_live_text("+\tunsigned retryUs =", "\n@@ ")
        self.run_cpp(r"""
#include <cassert>
#include <cerrno>
#include <fcntl.h>
#include <mutex>
#include <string>
#include <vector>
#include <unistd.h>
using MtpResponseCode = int;
enum { MTP_RESPONSE_OK, MTP_RESPONSE_SESSION_NOT_OPEN, kInvalidObjectHandle = -1 };
struct MtpServer {
    std::mutex mEventMutex;
    bool mSessionOpen = true;
    int mSessionID = 17, mSendObjectHandle = 9, mSendObjectFormat = 1;
    int mSendObjectFileSize = 42, mSendObjectModifiedTime = 7;
    struct Path {
        std::string value = "previous";
        void set(const char* path) { value = path; }
    } mSendObjectFilePath;
    MtpResponseCode doCloseSession();
};
struct MtpDevHandle {
    struct Fd {
        int fd = -1;
        int get() const { return fd; }
        void reset(int v) { fd = v; }
        operator int() const { return fd; }
    } mFd;
    int start(bool);
};
static int opens;
static constexpr char mtp_dev_path[] = "/dev/mtp_usb";
static int tryOpen(const char* path, int flags) {
    assert(path == mtp_dev_path && flags == (O_RDWR | O_CLOEXEC));
    if (++opens == 1) { errno = EINTR; return -1; }
    if (opens == 2) { errno = EBUSY; return -1; }
    return 23;
}
#define open tryOpen
""" + start + close_session + r"""
struct Transport {
    int count = 0;
    bool run() { return ++count == 7; }
};
static std::vector<unsigned> delays;
static void delay(unsigned usec) {
    delays.push_back(usec);
    if (delays.size() == 8) throw 1;
}
#define usleep delay
static void reconnect(Transport* server) {
""" + loop + r"""
int main() {
    MtpServer m;
    assert(m.doCloseSession() == MTP_RESPONSE_OK);
    assert(!m.mSessionOpen && m.mSessionID == 0);
    assert(m.mSendObjectHandle == kInvalidObjectHandle && !m.mSendObjectFormat);
    assert(!m.mSendObjectFileSize && !m.mSendObjectModifiedTime);
    assert(m.mSendObjectFilePath.value.empty());
    assert(m.doCloseSession() == MTP_RESPONSE_SESSION_NOT_OPEN);
    MtpDevHandle dev;
    assert(dev.start(false) == -1 && opens == 2);
    assert(dev.start(false) == 0 && dev.mFd.get() == 23);
    assert(dev.start(false) == 0 && opens == 3);
    Transport server;
    try { reconnect(&server); } catch (int) {}
    assert(delays == std::vector<unsigned>({50000, 100000, 200000, 400000,
                                            800000, 800000, 50000, 100000}));
}
""")

    def test_configfs_handshake_and_child_cleanup(self):
        config = function("+static bool SetJ706FUsbConfig(")
        stop = function("+bool TWPartitionManager::Stop_MTP_Child(void) {")
        disable = function("+bool TWPartitionManager::Disable_MTP(void) {")
        self.run_cpp(r"""
#include <cassert>
#include <chrono>
#include <mutex>
#include <string>
#include <vector>
#include <sys/wait.h>
#include <unistd.h>
#define LOGERR(...) ((void)0)
#define TW_HAS_MTP
static std::string mode, state, ready, fail;
static std::vector<std::string> calls;
namespace android::base {
std::string GetProperty(std::string key, const char*) {
    if (key == "sys.usb.config") return mode;
    if (key == "sys.usb.state") return state;
    assert(key == "sys.usb.ffs.ready");
    return ready;
}
bool SetProperty(std::string key, std::string value) {
    assert(key == "sys.usb.config");
    calls.push_back("set " + value);
    mode = value;
    return true;
}
bool WaitForProperty(std::string key, std::string value, std::chrono::milliseconds t) {
    assert(key == "sys.usb.state" && mode == value && t.count() > 0 && t.count() <= 3000);
    calls.push_back("wait " + value);
    if (value == fail) return false;
    state = mode;
    ready = value == "none" ? "0" : "1";
    return true;
}
}
struct TWPartitionManager {
    int mtppid = 42, mtp_write_fd = 8;
    bool Stop_MTP_Child();
    bool Disable_MTP();
};
static std::recursive_mutex j706fMtpMutex;
static int waits, kills, closes, releaseAt = 2;
#define rmdir(x) (0)
#define usleep(x) ((void)0)
static int fakeWait(int pid, int*, int flags) {
    assert(pid == 42);
    assert(flags == WNOHANG);
    return ++waits >= releaseAt ? pid : 0;
}
#define waitpid fakeWait
static int fakeKill(int pid, int sig) { assert(pid == 42 && sig == SIGKILL); ++kills; return 0; }
#define kill fakeKill
#define close(fd) do { assert((fd) == 8); ++closes; } while (0)
#define property_set(...) ((void)0)
namespace DataManager { void SetValue(const char*, int v) { assert(v == 0); } }
""" + config + stop + disable + r"""
int main() {
    mode = state = "adb"; ready = "1";
    assert(SetJ706FUsbConfig("mtp,adb"));
    assert(calls == std::vector<std::string>({"set none","wait none",
                                              "set mtp,adb","wait mtp,adb"}));
    calls.clear();
    assert(SetJ706FUsbConfig("mtp,adb") && calls.empty());
    TWPartitionManager pm;
    assert(pm.Disable_MTP() && state == "adb");
    assert(waits == 2 && kills == 0 && closes == 1);
    assert(pm.mtppid == 0 && pm.mtp_write_fd == -1);
    assert(pm.Disable_MTP() && waits == 2 && closes == 1);
    // Direct relock must not reset USB under a live ADB shell.
    calls.clear(); mode = state = "mtp,adb";
    TWPartitionManager hung;
    waits = 0; releaseAt = 110;
    assert(!hung.Stop_MTP_Child());
    assert(hung.mtppid == 42 && hung.mtp_write_fd == -1 && kills == 1);
    assert(calls.empty() && mode == "mtp,adb");
    assert(hung.Stop_MTP_Child() && hung.mtppid == 0 && closes == 2);
    mode = state = "adb";
    fail = "none"; calls.clear();
    assert(!SetJ706FUsbConfig("mtp,adb"));
    assert(calls == std::vector<std::string>({"set none","wait none","set adb"}));
    fail = "mtp,adb";
    assert(!SetJ706FUsbConfig("mtp,adb") && mode == "adb");
}
""")

    def test_relock_closes_pipe_and_reaps_only_mtp(self):
        stop = function("+bool TWPartitionManager::Stop_MTP_Child(void) {")
        self.assertIn("if (read_count == 0) _exit(0);", PATCH)
        self.run_cpp(r"""
#include <cassert>
#include <cerrno>
#include <cstdlib>
#include <mutex>
#include <sys/wait.h>
#include <unistd.h>
#define TW_HAS_MTP
#define LOGERR(...) ((void)0)
static std::recursive_mutex j706fMtpMutex;
static char kMtpActive[] = "/tmp/j706f-child-test.XXXXXX";
namespace DataManager { void SetValue(const char*, int v) { assert(v == 0); } }
struct TWPartitionManager {
    pid_t mtppid;
    int mtp_write_fd;
    bool Stop_MTP_Child();
};
""" + stop + r"""
int main() {
    assert(mkdtemp(kMtpActive));
    int cmd[2], ack[2];
    assert(!pipe(cmd) && !pipe(ack));
    pid_t other = fork();
    assert(other >= 0);
    if (!other) _exit(7);
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        close(cmd[1]);
        char c;
        if (read(cmd[0], &c, 1) == 0) assert(write(ack[1], "X", 1) == 1);
        _exit(0);
    }
    close(ack[1]);
    close(cmd[0]);
    TWPartitionManager pm{child, cmd[1]};
    assert(pm.Stop_MTP_Child() && pm.mtppid == 0 && pm.mtp_write_fd == -1);
    char c;
    assert(read(ack[0], &c, 1) == 1 && c == 'X');
    assert(waitpid(child, nullptr, WNOHANG) < 0 && errno == ECHILD);
    assert(access(kMtpActive, F_OK) < 0 && errno == ENOENT);
    int status;
    assert(waitpid(other, &status, 0) == other && WEXITSTATUS(status) == 7);
    assert(pm.Stop_MTP_Child());
}
""")

    def test_usb_rebind_only_after_ffs_is_ready(self):
        rc = (ROOT / 'recovery/root/init.recovery.qcom.rc').read_text()
        setup, bind = [block for block in rc.split('\n\n')
                       if 'on property:sys.usb.config=mtp,adb' in block]
        self.assertLess(setup.index('functions/mtp.gs0'), setup.index('start adbd'))
        self.assertLess(setup.index('functions/ffs.adb'), setup.index('start adbd'))
        self.assertNotIn('/UDC ', setup)
        self.assertNotIn('symlink ', bind)
        self.assertLess(bind.index('sys.usb.ffs.ready=1'), bind.index('/UDC '))
        self.assertLess(bind.index('/UDC '), bind.index('setprop sys.usb.state mtp,adb'))

    def test_image_requires_both_mtp_and_recovery_changes(self):
        files = {
            'system/etc/init/hw/init.rc': (b'rm /config/usb_gadget/g1/configs/b.1/f2\n'
                                           b'    rm /config/usb_gadget/g1/configs/b.1/f1\n'
                                           b'    setprop sys.usb.state none'),
            'system/lib64/libtwrpmtp-ffs.so': (
                b'J706F: reporting internal MTP storage as read-only\0'
                b'J706F: retrying MTP transport after start failure'),
            'system/bin/recovery': b'J706F: USB transition to ',
        }
        verify_source.check_mtp_reconnect(files)
        for path, data in files.items():
            for marker in data.split(b'\0'):
                self.assertIn(marker.decode(), patch_live_text(
                    "diff --git a/etc/init.rc", "diff --git a/gui/action.cpp")
                    if path.endswith("init.rc") else PATCH)
                with self.subTest(marker=marker), self.assertRaises(ValueError):
                    verify_source.check_mtp_reconnect({**files, path: data.replace(marker, b'')})
