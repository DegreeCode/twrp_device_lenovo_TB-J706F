"""Exercise the TeamWin adbd patch with host file descriptors and fake properties."""

import subprocess
import tempfile
import unittest
from pathlib import Path

from test_helpers import ROOT, compile_cpp, patch_live_text
import verify_source

PATCH = (ROOT / 'patches/adbd.patch').read_text()


def patched(start, end):
    lines = PATCH[PATCH.index(start):PATCH.index(end, PATCH.index(start))].splitlines()
    return '\n'.join(line[1:] for line in lines if line.startswith(('+', ' '))) + '\n'


class AdbdResetTest(unittest.TestCase):
    def test_reset_handoff(self):
        helpers = patched('+struct FfsEndpoints {', ' struct UsbFfsConnection :')
        release = patched('         Stop();', '     virtual bool Write(')
        self.assertLess(release.index('monitor_thread_.join()'), release.index('aio_context_.reset()'))
        source = r"""
#include <algorithm>
#include <cassert>
#include <chrono>
#include <future>
#include <linux/usb/functionfs.h>
#include <map>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace std::chrono_literals;
using adb_pollfd = pollfd;
static int adb_poll(adb_pollfd *p, int n, int ms) { return poll(p, n, ms); }
static int adb_read(int fd, void *p, size_t n) { return read(fd, p, n); }
struct unique_fd {
    int fd = -1;
    unique_fd() = default;
    unique_fd(unique_fd&& other) : fd(other.fd) { other.fd = -1; }
    void reset(int n = -1) { if (fd >= 0) close(fd); fd = n; }
    ~unique_fd() { reset(); }
    int get() const { return fd; }
};
static std::map<std::string, std::string> props{
    {"ro.product.vendor.device","J706F"}, {"init.svc.recovery","running"},
    {"sys.usb.configfs","1"}, {"sys.usb.ffs.ready","1"}
};
namespace android::base {
std::string GetProperty(const std::string& key, const char*) { return props[key]; }
bool GetBoolProperty(const std::string& key, bool) { return props[key] == "1"; }
}
""" + helpers + r"""
struct Connection {
    bool worker_started_ = true;
    std::string mode_;
    std::promise<FfsEndpoints> destruction_notifier_;
    unique_fd control_fd_, read_fd_, write_fd_;
    struct Monitor { void join() {} } monitor_thread_;
    struct Aio { void reset() {} } aio_context_;
    void Stop() {}
    void finish() {
""" + release + r"""
};
static int peer;
static FfsEndpoints finish(std::string mode, bool started = true) {
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, pair) == 0);
    peer = pair[1];
    Connection c;
    c.control_fd_.reset(pair[0]);
    c.read_fd_.reset(dup(pair[0]));
    c.write_fd_.reset(dup(pair[0]));
    c.worker_started_ = started;
    c.mode_ = mode;
    auto future = c.destruction_notifier_.get_future();
    c.finish();
    assert(c.control_fd_.get() < 0 && c.read_fd_.get() < 0 && c.write_fd_.get() < 0);
    return future.get();
}
static void send_event(int type) {
    usb_functionfs_event ev{};
    ev.type = type;
    assert(write(peer, &ev, sizeof(ev)) == sizeof(ev));
}
int main() {
    using namespace std::chrono;
    for (std::string mode : {"adb", "mtp,adb"}) {
        props["sys.usb.state"] = props["sys.usb.config"] = mode;
        for (bool queued : {false, true}) {
            auto ep = finish(mode);
            assert(ep.bulk_in.get() >= 0 && ep.bulk_out.get() >= 0);
            if (queued) send_event(FUNCTIONFS_ENABLE);
            std::thread host([queued] {
                if (queued) return;
                send_event(FUNCTIONFS_DISABLE);
                send_event(FUNCTIONFS_SUSPEND);
                send_event(FUNCTIONFS_RESUME);
                std::this_thread::sleep_for(80ms);
                send_event(FUNCTIONFS_ENABLE);
            });
            assert(WaitForFfsEnable(ep));
            host.join();
            close(peer);
        }
        for (int event : {FUNCTIONFS_UNBIND, FUNCTIONFS_BIND, FUNCTIONFS_SETUP}) {
            auto ep = finish(mode);
            send_event(event);
            send_event(FUNCTIONFS_ENABLE);
            assert(!WaitForFfsEnable(ep));
            close(peer);
        }
        for (auto key : {"sys.usb.config", "sys.usb.state", "sys.usb.ffs.ready",
                         "ro.product.vendor.device", "init.svc.recovery",
                         "sys.usb.configfs", "sys.usb.adb.disabled"}) {
            auto ep = finish(mode);
            std::string saved = props[key];
            props[key] = std::string(key) == "sys.usb.adb.disabled" ? "1" : "none";
            send_event(FUNCTIONFS_ENABLE);
            assert(!WaitForFfsEnable(ep));
            props[key] = saved;
            close(peer);
        }
        auto unplug = finish(mode);
        close(peer);
        assert(!WaitForFfsEnable(unplug));
        auto short_read = finish(mode);
        assert(write(peer, "x", 1) == 1);
        assert(!WaitForFfsEnable(short_read));
        close(peer);
        assert(finish(mode, false).control.get() == -1);
        close(peer);
        assert(finish(mode == "adb" ? "mtp,adb" : "adb").control.get() == -1);
        close(peer);
    }
    auto timeout = finish("mtp,adb");
    send_event(FUNCTIONFS_DISABLE);
    auto start = steady_clock::now();
    assert(!WaitForFfsEnable(timeout));
    auto elapsed = steady_clock::now() - start;
    assert(elapsed >= 450ms && elapsed < 2s);
    close(peer);
    for (auto other : {"sideload", "fastboot", "none"}) {
        props["sys.usb.config"] = other;
        assert(J706FRecoveryMode().empty());
    }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / 'test'
            compile_cpp(source, binary, libs=['-pthread'])
            subprocess.run([binary], timeout=10, check=True)

    def test_adb_link_and_image_guards(self):
        rc = patch_live_text('diff --git a/etc/init.rc', 'diff --git a/gui/action.cpp')
        setup, bind = rc.split('on property:sys.usb.config=adb && property:sys.usb.ffs.ready=1')
        self.assertNotIn('symlink ', bind)
        self.assertIn('start adbd', setup)
        files = {'system/bin/adbd': PATCH.encode(), 'system/etc/init/hw/init.rc': (rc + '\n').encode()}
        verify_source.check_ffs_reset(files)
        for path, marker in [('system/bin/adbd', b'J706F: reusing FunctionFS'),
                             ('system/etc/init/hw/init.rc', b'start adbd'),
                             ('system/etc/init/hw/init.rc', b'sys.usb.ffs.ready=1')]:
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                verify_source.check_ffs_reset({**files, path: files[path].replace(marker, b'')})
