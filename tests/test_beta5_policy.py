"""Host tests for the Beta 5-1 / Beta 5-2 controlled-write, partition and ZIP policies."""

from pathlib import Path
import subprocess
import tempfile
import unittest

from test_helpers import compile_cpp, compile_harnesses, patch_live_text, write_fake_properties

ENFORCE_FUNCTION = patch_live_text(
    "+bool EnforceProtectedPartitionsRo() {", "+bool AllowControlledUpdater(")
ALLOW_FUNCTIONS = (
    patch_live_text("+using Fields = std::map", "+bool EnforceProtectedPartitionsRo() {")
    + "\n"
    + patch_live_text("+bool AllowControlledUpdater(", "+}  // namespace")
)
RESTORE_GATE_FUNCTION = patch_live_text(
    "+\tstruct stat restore_dir", "+\tstruct stat pending")


HARNESS = r"""
#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <linux/fs.h>
#include <map>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <string>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/system_properties.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

static std::map<std::string, std::string> props;
static std::map<std::string, dev_t> statAliases;
static std::map<int, int> roState;
static std::vector<int> setValues;
static std::vector<int> closedFds;
static std::string lastOpenPath;
static int lastOpenFlags = 0;
static int openCalls = 0;
static int getCalls = 0;
static int nextFd = 40;
static bool failSet = false;
static bool failGet = false;
static bool forceUnlockedReadback = false;

extern "C" int __system_property_get(const char* name, char* value) {
    auto it = props.find(name);
    const std::string v = it == props.end() ? std::string() : it->second;
    std::memcpy(value, v.c_str(), v.size() + 1);
    return static_cast<int>(v.size());
}

static int fake_open(const char* path, int flags, ...) {
    ++openCalls;
    lastOpenPath = path;
    lastOpenFlags = flags;
    return nextFd++;
}

static int fake_fstat(int fd, struct stat* st) {
    std::memset(st, 0, sizeof(*st));
    if (fd <= 0) return -1;
    st->st_mode = S_IFBLK;
    st->st_rdev = static_cast<dev_t>(fd);
    st->st_size = 4096;
    return 0;
}

static int fake_stat(const char* path, struct stat* st) {
    std::memset(st, 0, sizeof(*st));
    auto it = statAliases.find(path);
    if (it == statAliases.end()) return -1;
    st->st_mode = S_IFBLK;
    st->st_rdev = it->second;
    return 0;
}

static int fake_ioctl(int fd, unsigned long request, int* arg) {
    if (request == BLKROSET) {
        setValues.push_back(*arg);
        if (failSet) return -1;
        roState[fd] = *arg;
        return 0;
    }
    if (request == BLKROGET) {
        ++getCalls;
        if (failGet) return -1;
        *arg = forceUnlockedReadback ? 1 : roState[fd];
        return 0;
    }
    return -1;
}

static int fake_close(int fd) {
    closedFds.push_back(fd);
    return 0;
}

#define open fake_open
#define fstat fake_fstat
#define stat(...) fake_stat(__VA_ARGS__)
#define ioctl fake_ioctl
#define close fake_close

#include "RecoveryPolicy.h"

static void setProp(const char* name, const char* value) {
    if (!value) {
        props.erase(name);
    } else {
        props[name] = value;
    }
}

static void resetProps() {
    props.clear();
    setProp("ro.product.vendor.device", "J706F");
    setProp("ro.boot.slot_suffix", "_a");
}

static void resetIo() {
    roState.clear();
    setValues.clear();
    closedFds.clear();
    statAliases.clear();
    lastOpenPath.clear();
    lastOpenFlags = 0;
    openCalls = 0;
    getCalls = 0;
    nextFd = 40;
    failSet = false;
    failGet = false;
    forceUnlockedReadback = false;
}

static void putTail32(std::vector<unsigned char>& b, size_t at, uint32_t v) {
    std::memcpy(b.data() + at, &v, sizeof(v));
}

static void putTail64(std::vector<unsigned char>& b, size_t at, uint64_t v) {
    std::memcpy(b.data() + at, &v, sizeof(v));
}

static void putBe32(std::vector<unsigned char>& b, size_t at, uint32_t v) {
    b[at] = static_cast<unsigned char>(v >> 24);
    b[at + 1] = static_cast<unsigned char>(v >> 16);
    b[at + 2] = static_cast<unsigned char>(v >> 8);
    b[at + 3] = static_cast<unsigned char>(v);
}

static void putRowBase(std::vector<unsigned char>& h) {
    std::memcpy(h.data(), "ANDROID!", 8);
    putTail32(h, 8, 4096);
    putTail32(h, 12, 0x8000);
    putTail32(h, 16, 4096);
    putTail32(h, 20, 0x1000000);
    putTail32(h, 24, 0);
    putTail32(h, 32, 0x100);
    putTail32(h, 36, 4096);
    putTail32(h, 40, 2);
    putTail32(h, 1644, 1660);
    putTail32(h, 1648, 4096);
    putTail64(h, 1652, 0x1f00000);
}

static std::vector<unsigned char> makeBootHeader() {
    std::vector<unsigned char> h(4096, 0);
    putRowBase(h);
    return h;
}

static std::vector<unsigned char> makeRecoveryHeader() {
    std::vector<unsigned char> h(4096, 0);
    putRowBase(h);
    putTail32(h, 1632, 8192);
    putTail64(h, 1636, 4096 + 4096 + 4096);
    return h;
}

static std::vector<unsigned char> makeDtboHeader(uint32_t magic = 0xd7b7ab1eU,
                                                 uint32_t total = 256,
                                                 uint32_t headerSize = 32,
                                                 uint32_t entrySize = 32,
                                                 uint32_t count = 1,
                                                 uint32_t offset = 32) {
    std::vector<unsigned char> h(64, 0);
    putBe32(h, 0, magic);
    putBe32(h, 4, total);
    putBe32(h, 8, headerSize);
    putBe32(h, 12, entrySize);
    putBe32(h, 16, count);
    putBe32(h, 20, offset);
    putBe32(h, 24, 2048);
    putBe32(h, 28, 0);
    return h;
}

int main() {
    using namespace j706f;

    resetProps();
    resetIo();

    // Permanent factory/modem/security partitions and private volumes.
    const char* permanent[] = {
        "persist", "ssd", "keystore", "frp", "fpinfo", "lenovocust", "lenovoraw",
        "cdt", "ddr", "devinfo", "dip", "spunvm", "limits", "uefivarstore",
        "secdata", "modemst1", "modemst2", "fsg", "fsc",
    };
    for (const char* name : permanent) {
        assert(permanentProtectedBlock(name));
        assert(permanentProtectedBlock(std::string("/dev/block/by-name/") + name));
        assert(privateBlock(name));
    }
    for (const char* name : {"boot", "boot_a", "recovery", "dtbo", "vbmeta", "super",
                             "system", "vendor", "userdata", "metadata", "misc"}) {
        assert(!permanentProtectedBlock(name));
        assert(!permanentProtectedBlock(std::string("/dev/block/by-name/") + name));
    }
    assert(!permanentProtectedBlock(""));

    statAliases["/virtual/alias"] = 77;
    statAliases["/dev/block/by-name/ssd"] = 77;
    assert(permanentProtectedBlock("/virtual/alias"));
    assert(privateBlock("/virtual/alias"));
    statAliases.clear();

    // Controlled raw write targets are active-slot boot, recovery and dtbo only.
    for (const char* name : {"boot", "recovery", "dtbo"}) {
        const std::string mount = std::string("/") + name;
        const std::string device = std::string("/dev/block/by-name/") + name + "_a";
        assert(controlledWriteTarget(mount, device));
    }
    assert(!controlledWriteTarget("/boot", "/dev/block/by-name/boot_b"));
    assert(!controlledWriteTarget("/boot", "/dev/block/by-name/boot"));
    for (const char* name : {"vbmeta", "vbmeta_system", "super", "userdata", "metadata",
                             "misc"}) {
        const std::string mount = std::string("/") + name;
        const std::string device = std::string("/dev/block/by-name/") + name + "_a";
        assert(!controlledWriteTarget(mount, device));
    }
    for (const char* name : permanent) {
        const std::string mount = std::string("/") + name;
        const std::string device = std::string("/dev/block/by-name/") + name + "_a";
        assert(!controlledWriteTarget(mount, device));
    }
    setProp("ro.boot.slot_suffix", "_b");
    assert(controlledWriteTarget("/boot", "/dev/block/by-name/boot_b"));
    assert(!controlledWriteTarget("/boot", "/dev/block/by-name/boot_a"));
    setProp("ro.boot.slot_suffix", "_a");
    setProp("ro.product.vendor.device", "OTHER");
    assert(!controlledWriteTarget("/boot", "/dev/block/by-name/boot_a"));
    resetProps();

    // Block alias to userdata must not become a controlled writable target.
    statAliases["/dev/block/by-name/boot_a"] = 99;
    statAliases["/dev/block/by-name/userdata"] = 99;
    assert(!controlledWriteTarget("/boot", "/dev/block/by-name/boot_a"));
    statAliases.clear();

    // Scoped unlock: BLKROSET=0 + BLKROGET==0, then automatic BLKROSET=1 + BLKROGET==1.
    resetIo();
    {
        ScopedBlockWriteUnlock guard;
        assert(guard.unlock("/boot", "/dev/block/by-name/boot_a"));
        assert(openCalls == 1);
        assert(lastOpenPath == "/dev/block/by-name/boot_a");
        assert(lastOpenFlags == (O_RDONLY | O_CLOEXEC));
        assert(!setValues.empty() && setValues.back() == 0);
        assert(getCalls == 1);
        const int fd = 40;
        assert(roState[fd] == 0);
        assert(closedFds.empty());
    }
    assert(setValues.size() == 2 && setValues[0] == 0 && setValues[1] == 1);
    assert(getCalls == 2);
    assert(roState[40] == 1);
    assert(closedFds.size() == 1 && closedFds[0] == 40);

    // Explicit relock also reports verified state and closes the descriptor.
    resetIo();
    {
        ScopedBlockWriteUnlock guard;
        assert(guard.unlock("/recovery", "/dev/block/by-name/recovery_a"));
        assert(guard.relock());
        assert(setValues.size() == 2 && setValues[1] == 1);
        assert(closedFds.size() == 1);
        assert(!guard.relock());
        assert(closedFds.size() == 1);
    }

    // Failure after BLKROSET=0 attempts to re-lock before closing.
    resetIo();
    {
        ScopedBlockWriteUnlock guard;
        forceUnlockedReadback = true;
        assert(!guard.unlock("/boot", "/dev/block/by-name/boot_a"));
        assert(setValues.size() == 2 && setValues[0] == 0 && setValues[1] == 1);
        assert(closedFds.size() == 1);
        forceUnlockedReadback = false;
    }

    // Refusals: lab mode, inactive slot, private and permanent targets.
    resetIo();
    setProp("ro.boot.serialno", "lab");
    setProp("ro.boot.j706f_lab", "1");
    {
        ScopedBlockWriteUnlock guard;
        assert(!guard.unlock("/boot", "/dev/block/by-name/boot_a"));
        assert(openCalls == 0);
    }
    resetProps();
    const char* refused[][2] = {
        {"/boot", "/dev/block/by-name/boot_b"},
        {"/persist", "/dev/block/by-name/persist_a"},
        {"/userdata", "/dev/block/by-name/userdata_a"},
        {"/metadata", "/dev/block/by-name/metadata_a"},
        {"/misc", "/dev/block/by-name/misc_a"},
        {"/vbmeta", "/dev/block/by-name/vbmeta_a"},
        {"/ssd", "/dev/block/by-name/ssd_a"},
        {"/fsc", "/dev/block/by-name/fsc_a"},
    };
    for (const auto& target : refused) {
        ScopedBlockWriteUnlock guard;
        assert(!guard.unlock(target[0], target[1]));
        assert(openCalls == 0);
    }

    // ROW boot header v2.
    const auto boot = makeBootHeader();
    constexpr uint64_t bootTotal = 4096 + 4096 * 3;
    assert(validBootHeader(boot.data(), 4096, bootTotal));
    std::vector<unsigned char> fullBoot(bootTotal, 0);
    std::memcpy(fullBoot.data(), boot.data(), boot.size());
    assert(validBoot(fullBoot.data(), fullBoot.size()));
    assert(validPartitionHeader("/boot", boot.data(), 4096, bootTotal));
    assert(!validBootHeader(boot.data(), 1660, bootTotal));
    assert(!validBootHeader(boot.data(), 4095, bootTotal));
    assert(!validBootHeader(boot.data(), 4096, 4095));
    assert(!validBootHeader(boot.data(), 4096, bootTotal - 1));
    assert(!validBootHeader(nullptr, 4096, bootTotal));
    {
        auto bad = boot;
        bad[0] = 0x3a;
        bad[1] = 0xff;
        bad[2] = 0x26;
        bad[3] = 0xed;
        assert(!validBootHeader(bad.data(), 4096, bootTotal));
    }
    for (size_t at : {size_t(12), size_t(20), size_t(32), size_t(36),
                      size_t(40), size_t(1644), size_t(1648)}) {
        auto bad = boot;
        putTail32(bad, at, 0);
        assert(!validBootHeader(bad.data(), 4096, bootTotal));
    }
    for (size_t at : {size_t(24), size_t(1632), size_t(1636)}) {
        auto bad = boot;
        putTail32(bad, at, 1);
        assert(!validBootHeader(bad.data(), 4096, bootTotal));
    }
    {
        auto bad = boot;
        putTail32(bad, 1640, 1);
        assert(!validBootHeader(bad.data(), 4096, bootTotal));
    }
    {
        auto bad = boot;
        putTail32(bad, 8, 0);
        assert(!validBootHeader(bad.data(), 4096, bootTotal));
        putTail32(bad, 8, 4097);
        assert(!validBootHeader(bad.data(), 4096, bootTotal));
        auto overflow = boot;
        putTail32(overflow, 8, 0xffffffffU);
        putTail32(overflow, 16, 0xffffffffU);
        putTail32(overflow, 1648, 0xffffffffU);
        assert(!validBootHeader(overflow.data(), 4096, 1ULL << 33));
    }
    {
        auto bad = boot;
        putTail32(bad, 1652, 0);
        assert(!validBootHeader(bad.data(), 4096, bootTotal));
        bad = boot;
        putTail32(bad, 1656, 1);
        assert(!validBootHeader(bad.data(), 4096, bootTotal));
    }

    // ROW recovery header v2 with mandatory recovery DTBO.
    const auto recovery = makeRecoveryHeader();
    constexpr uint64_t recoveryTotal = 4096 + 4096 + 4096 + 8192 + 4096;
    assert(validRecoveryHeader(recovery.data(), 4096, recoveryTotal));
    assert(validPartitionHeader("/recovery", recovery.data(), 4096, recoveryTotal));
    assert(!validBootHeader(recovery.data(), 4096, recoveryTotal));
    assert(!validRecoveryHeader(recovery.data(), 1660, recoveryTotal));
    assert(!validRecoveryHeader(recovery.data(), 4095, recoveryTotal));
    assert(!validRecoveryHeader(recovery.data(), 4096, recoveryTotal - 1));
    {
        auto bad = recovery;
        putTail32(bad, 1632, 0);
        assert(!validRecoveryHeader(bad.data(), 4096, recoveryTotal));
        bad = recovery;
        putTail64(bad, 1636, 4096 + 4096 + 4096 + 1);
        assert(!validRecoveryHeader(bad.data(), 4096, recoveryTotal));
        bad = recovery;
        putTail32(bad, 1632, 4096 + 1);
        assert(!validRecoveryHeader(bad.data(), 4096, 4096 + 4096 + 4096 + 4096 + 4096));
    }
    for (size_t at : {size_t(8), size_t(16), size_t(1648)}) {
        auto bad = recovery;
        putTail32(bad, at, 0);
        assert(!validRecoveryHeader(bad.data(), 4096, recoveryTotal));
    }
    {
        auto bad = recovery;
        putTail32(bad, 24, 1);
        assert(!validRecoveryHeader(bad.data(), 4096, recoveryTotal));
    }
    {
        auto bad = recovery;
        bad[0] = 0x3a;
        bad[1] = 0xff;
        bad[2] = 0x26;
        bad[3] = 0xed;
        assert(!validRecoveryHeader(bad.data(), 4096, recoveryTotal));
        auto overflow = recovery;
        putTail32(overflow, 8, 0xffffffffU);
        putTail32(overflow, 16, 0xffffffffU);
        putTail32(overflow, 1632, 0xffffffffU);
        putTail32(overflow, 1648, 0xffffffffU);
        putTail64(overflow, 1636, 4096ULL + ((0xffffffffULL + 4095) & ~4095ULL) +
                                  ((0xffffffffULL + 4095) & ~4095ULL));
        assert(!validRecoveryHeader(overflow.data(), 4096, 1ULL << 34));
    }

    // Big-endian DTBO table header.
    const auto dtbo = makeDtboHeader();
    assert(validDtboHeader(dtbo.data(), 32, 256));
    assert(validDtboHeader(dtbo.data(), 64, 4096));
    assert(validPartitionHeader("/dtbo", dtbo.data(), 64, 4096));
    assert(!validPartitionHeader("/vbmeta", dtbo.data(), 64, 4096));
    assert(!validDtboHeader(dtbo.data(), 31, 256));
    assert(!validDtboHeader(dtbo.data(), 32, 31));
    assert(!validDtboHeader(nullptr, 32, 256));
    {
        auto bad = makeDtboHeader(0x12345678U);
        assert(!validDtboHeader(bad.data(), 32, 256));
        bad = makeDtboHeader(0xd7b7ab1eU, 256, 16);
        assert(!validDtboHeader(bad.data(), 32, 256));
        bad = makeDtboHeader(0xd7b7ab1eU, 16, 32);
        assert(!validDtboHeader(bad.data(), 32, 256));
        bad = makeDtboHeader(0xd7b7ab1eU, 512, 32);
        assert(!validDtboHeader(bad.data(), 32, 256));
        bad = makeDtboHeader(0xd7b7ab1eU, 256, 32, 16);
        assert(!validDtboHeader(bad.data(), 32, 256));
        bad = makeDtboHeader(0xd7b7ab1eU, 256, 32, 32, 0);
        assert(!validDtboHeader(bad.data(), 32, 256));
        bad = makeDtboHeader(0xd7b7ab1eU, 256, 32, 32, 1, 16);
        assert(!validDtboHeader(bad.data(), 32, 256));
        bad = makeDtboHeader(0xd7b7ab1eU, 256, 32, 32, 8, 40);
        assert(!validDtboHeader(bad.data(), 32, 256));
        bad = makeDtboHeader(0xd7b7ab1eU, 256, 32, 32, 1, 300);
        assert(!validDtboHeader(bad.data(), 32, 256));
        bad = makeDtboHeader(0xd7b7ab1eU, 0x100, 32, 0xffffffffU, 0xffffffffU, 32);
        assert(!validDtboHeader(bad.data(), 32, 0x100));
        bad = makeDtboHeader(0xd7b7ab1eU, 0xffffffffU, 32, 0xffffffffU,
                             0xffffffffU, 32);
        assert(!validDtboHeader(bad.data(), 32, 0xffffffffULL));
    }
    return 0;
}
"""


class Beta5PolicyTest(unittest.TestCase):
    def test_controlled_write_policy_and_headers(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_fake_properties(Path(tmp))
            binary = Path(tmp) / "policy_test"
            compile_cpp(HARNESS, binary, include_dirs=(tmp,), libs=("-lcrypto",))
            subprocess.run([binary], check=True)


ENFORCE_HARNESS = r"""
#include <algorithm>
#include <cassert>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <linux/fs.h>
#include <map>
#include <string>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

static std::vector<std::string> errors;
static void addLog(const char* fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    errors.push_back(buf);
}
#define LOGERR(...) addLog(__VA_ARGS__)

enum class Fault { None, Open, Regular, Duplicate, Set, GetIoctl, Unlocked };
static Fault fault = Fault::None;
static size_t faultIndex = 0;
static std::map<int, size_t> fdIndex;
static std::map<int, int> roState;
static std::vector<std::string> openedPaths;
static std::vector<int> setValues;
static std::vector<int> readbackValues;
static int openCalls = 0;
static int getCalls = 0;
static int closeCalls = 0;
static int nextFd = 100;

static int fake_open(const char* path, int flags) {
    assert(flags == (O_RDONLY | O_CLOEXEC));
    ++openCalls;
    openedPaths.push_back(path);
    const size_t idx = openedPaths.size() - 1;
    if (fault == Fault::Open && idx == faultIndex) {
        errno = ENOENT;
        return -1;
    }
    const int fd = nextFd++;
    fdIndex[fd] = idx;
    return fd;
}

static int fake_fstat(int fd, struct stat* st) {
    std::memset(st, 0, sizeof(*st));
    const auto it = fdIndex.find(fd);
    assert(it != fdIndex.end());
    const size_t idx = it->second;
    st->st_mode = (fault == Fault::Regular && idx == faultIndex) ? S_IFREG : S_IFBLK;
    dev_t rdev = static_cast<dev_t>(1000 + idx);
    if (fault == Fault::Duplicate && idx == faultIndex) {
        rdev = idx == 0 ? static_cast<dev_t>(1001) : static_cast<dev_t>(1000);
    }
    st->st_rdev = rdev;
    st->st_size = 4096;
    return 0;
}

static int fake_ioctl(int fd, unsigned long request, int* arg) {
    const auto it = fdIndex.find(fd);
    assert(it != fdIndex.end());
    const size_t idx = it->second;
    if (request == BLKROSET) {
        assert(arg && *arg == 1);
        setValues.push_back(*arg);
        if (fault == Fault::Set && idx == faultIndex) return -1;
        roState[fd] = *arg;
        return 0;
    }
    assert(request == BLKROGET);
    ++getCalls;
    if (fault == Fault::GetIoctl && idx == faultIndex) return -1;
    const int value = (fault == Fault::Unlocked && idx == faultIndex) ? 0 : roState[fd];
    *arg = value;
    readbackValues.push_back(value);
    return 0;
}

static int fake_close(int fd) {
    ++closeCalls;
    fdIndex.erase(fd);
    return 0;
}

#define open fake_open
#define fstat fake_fstat
#define ioctl fake_ioctl
#define close fake_close
""" + ENFORCE_FUNCTION + r"""

static void resetIo(Fault nextFault, size_t nextIndex) {
    fault = nextFault;
    faultIndex = nextIndex;
    errors.clear();
    fdIndex.clear();
    roState.clear();
    openedPaths.clear();
    setValues.clear();
    readbackValues.clear();
    openCalls = 0;
    getCalls = 0;
    closeCalls = 0;
    nextFd = 100;
}

static std::string expectedPath(size_t i) {
    static const char* const groups[] = {
        "persist", "ssd", "keystore", "frp", "fpinfo", "lenovocust",
        "lenovoraw", "cdt", "ddr", "devinfo", "dip", "spunvm", "limits",
        "uefivarstore", "secdata", "modemst1", "modemst2", "fsg", "fsc",
        "userdata", "metadata", "misc",
        "boot_a", "boot_b", "recovery_a", "recovery_b", "dtbo_a", "dtbo_b",
        "vbmeta_a", "vbmeta_b", "vbmeta_system_a", "vbmeta_system_b", "super",
    };
    static_assert(sizeof(groups) / sizeof(groups[0]) == 33, "partition list");
    return std::string("/dev/block/by-name/") + groups[i];
}

int main() {
    resetIo(Fault::None, 0);
    assert(EnforceProtectedPartitionsRo());
    assert(openCalls == 33 && openedPaths.size() == 33);
    for (size_t i = 0; i < 33; ++i) {
        assert(openedPaths[i] == expectedPath(i));
    }
    assert(setValues.size() == 33);
    assert(std::all_of(setValues.begin(), setValues.end(),
                       [](int v) { return v == 1; }));
    assert(getCalls == 33 && readbackValues.size() == 33);
    assert(std::all_of(readbackValues.begin(), readbackValues.end(),
                       [](int v) { return v == 1; }));
    assert(closeCalls == 33 && errors.empty());

    for (size_t target = 0; target < 33; ++target) {
        for (Fault f : {Fault::Open, Fault::Regular, Fault::Duplicate,
                        Fault::Set, Fault::GetIoctl, Fault::Unlocked}) {
            resetIo(f, target);
            assert(!EnforceProtectedPartitionsRo());
            assert(openCalls == 33 && openedPaths.size() == 33);
            for (size_t i = 0; i < 33; ++i) {
                assert(openedPaths[i] == expectedPath(i));
            }
            assert(errors.size() == 1);
            if (f == Fault::Open || f == Fault::Regular || f == Fault::Duplicate) {
                assert(closeCalls == (f == Fault::Open ? 32 : 33));
                assert(setValues.size() == 32);
                assert(getCalls == 32 && readbackValues.size() == 32);
                assert(std::all_of(readbackValues.begin(), readbackValues.end(),
                                   [](int v) { return v == 1; }));
            } else if (f == Fault::Set) {
                assert(closeCalls == 33 && setValues.size() == 33);
                assert(std::all_of(setValues.begin(), setValues.end(),
                                   [](int v) { return v == 1; }));
                assert(getCalls == 32 && readbackValues.size() == 32);
            } else if (f == Fault::GetIoctl) {
                assert(closeCalls == 33);
                assert(setValues.size() == 33 && getCalls == 33);
                assert(readbackValues.size() == 32);
            } else {
                assert(closeCalls == 33);
                assert(setValues.size() == 33 && getCalls == 33);
                assert(readbackValues.size() == 33);
                assert(std::count(readbackValues.begin(), readbackValues.end(), 0) == 1);
            }
        }
    }
    return 0;
}
"""


ALLOW_HARNESS = r"""
// The recovery patch uses the BoringSSL streaming SHA API.
#define OPENSSL_SUPPRESS_DEPRECATED
#include <algorithm>
#include <cassert>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <sstream>
#include <string>
#include <vector>
#include "OtaPolicy.h"

static constexpr int kCompressStored = 0;
static constexpr char UPDATE_BINARY_NAME[] =
    "META-INF/com/google/android/update-binary";
static constexpr char AB_OTA[] = "payload_properties.txt";
static constexpr int PROPERTY_VALUE_MAX = 92;

static std::vector<std::string> errors;
static std::vector<std::string> infos;
static void addLog(std::vector<std::string>& sink, const char* fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    sink.push_back(buf);
}
#define LOGERR(...) addLog(errors, __VA_ARGS__)
#define LOGINFO(...) addLog(infos, __VA_ARGS__)

static std::map<std::string, std::string> props;
static int property_get(const char* name, char* value, const char* def) {
    const auto it = props.find(name);
    const std::string v = it == props.end() ? std::string(def) : it->second;
    std::memcpy(value, v.c_str(), v.size() + 1);
    return static_cast<int>(v.size());
}
extern "C" int __system_property_get(const char* name, char* value) {
    const auto it = props.find(name);
    const std::string v = it == props.end() ? std::string() : it->second;
    std::memcpy(value, v.c_str(), v.size() + 1);
    return static_cast<int>(v.size());
}

struct ZipEntry64 {
    uint64_t uncompressed_length = 0;
    int64_t offset = 0;
    uint64_t compressed_length = 0;
    int method = 0;
};

struct FakeEntry {
    std::string bytes;
    int method = kCompressStored;
    uint64_t offset = 0;
};

struct ZipArchive {
    std::map<std::string, FakeEntry> entries;
    uint64_t nextOffset = 1;
};
using ZipArchiveHandle = ZipArchive*;

static uint64_t addEntry(ZipArchive& zip, const std::string& name,
                         const std::string& bytes, int method = kCompressStored) {
    FakeEntry entry;
    entry.bytes = bytes;
    entry.method = method;
    entry.offset = zip.nextOffset++;
    zip.entries[name] = entry;
    return entry.offset;
}

static int FindEntry(ZipArchiveHandle zip, const char* name, ZipEntry64* entry) {
    const auto it = zip->entries.find(name);
    if (it == zip->entries.end()) return -1;
    entry->uncompressed_length = it->second.bytes.size();
    entry->compressed_length = it->second.bytes.size();
    entry->offset = static_cast<int64_t>(it->second.offset);
    entry->method = it->second.method;
    return 0;
}

static int ExtractToMemory(ZipArchiveHandle zip, const ZipEntry64* entry,
                           uint8_t* dest, size_t size) {
    for (const auto& item : zip->entries) {
        if (item.second.offset != static_cast<uint64_t>(entry->offset)) continue;
        if (item.second.bytes.size() != size) return -1;
        std::memcpy(dest, item.second.bytes.data(), size);
        return 0;
    }
    return -1;
}

struct Package {
    std::vector<uint8_t> data;
    uint64_t GetPackageSize() const { return data.size(); }
    bool ReadFullyAtOffset(uint8_t* dest, size_t count, int64_t offset) const {
        if (offset < 0 || static_cast<uint64_t>(offset) > data.size() ||
            count > data.size() - static_cast<uint64_t>(offset)) return false;
        std::memcpy(dest, data.data() + offset, count);
        return true;
    }
};
""" + ALLOW_FUNCTIONS + r"""

static void resetAllow(const std::string& device = "J706F") {
    errors.clear();
    infos.clear();
    props.clear();
    props["ro.product.vendor.device"] = device;
}

static bool hasLog(const std::vector<std::string>& logs, const std::string& needle) {
    return std::any_of(logs.begin(), logs.end(), [&](const std::string& line) {
        return line.find(needle) != std::string::npos;
    });
}

static void appendBe32(std::string& out, uint32_t value) {
    for (int shift = 24; shift >= 0; shift -= 8) {
        out.push_back(static_cast<char>((value >> shift) & 0xff));
    }
}

static void appendBe64(std::string& out, uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<char>((value >> shift) & 0xff));
    }
}

static std::string sha256B64(const std::string& data) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    unsigned int length = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    assert(ctx);
    assert(EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1);
    assert(EVP_DigestUpdate(ctx, data.data(), data.size()) == 1);
    assert(EVP_DigestFinal_ex(ctx, digest, &length) == 1);
    EVP_MD_CTX_free(ctx);
    assert(length == SHA256_DIGEST_LENGTH);
    unsigned char text[45];
    const int encoded = EVP_EncodeBlock(text, digest, length);
    assert(encoded == 44);
    return std::string(reinterpret_cast<char*>(text), encoded);
}

static std::string makeOtaProps(const std::string& payload,
                                const std::string& metadata) {
    return "FILE_SIZE=" + std::to_string(payload.size()) + "\n" +
           "FILE_HASH=" + sha256B64(payload) + "\n" +
           "METADATA_SIZE=" + std::to_string(metadata.size()) + "\n" +
           "METADATA_HASH=" + sha256B64(metadata) + "\n";
}

static std::string makePartitionUpdate(const std::string& name) {
    std::string inner("\x0a", 1);
    inner.push_back(static_cast<char>(name.size()));
    inner += name;
    inner += std::string("\x3a\x24\x08\x01\x12\x20", 6) + std::string(32, 'H');
    std::string out("\x6a", 1);
    out.push_back(static_cast<char>(inner.size()));
    out += inner;
    return out;
}

static void addValidOta(ZipArchive& zip, Package& package,
                        const std::string& preDevice,
                        const std::string& partition = "boot") {
    std::string manifest("\x18\x80\x20", 3);
    manifest += makePartitionUpdate(partition);
    for (const char* name : {"recovery", "dtbo", "vbmeta", "vbmeta_system",
                             "product", "system", "system_ext", "vendor"})
        manifest += makePartitionUpdate(name);
    std::string metadata = "CrAU";
    appendBe64(metadata, 2);
    appendBe64(metadata, manifest.size());
    appendBe32(metadata, 0);
    metadata += manifest;
    const std::string payload = metadata + std::string(150000, 'P');
    addEntry(zip, "payload.bin", payload);
    zip.entries["payload.bin"].offset = 0;
    package.data.assign(payload.begin(), payload.end());
    addEntry(zip, AB_OTA, makeOtaProps(payload, metadata));
    addEntry(zip, "META-INF/com/android/metadata",
             "ota-type=AB\npre-device=" + preDevice + "\n");
}

int main() {
    std::string hashes;
    // Standard update-binary ZIP on J706F without lab mode.
    resetAllow();
    {
        ZipArchive zip;
        Package package;
        j706f::OtaPlan parts;
        addEntry(zip, UPDATE_BINARY_NAME, "updater");
        assert(AllowControlledUpdater(&package, &zip, parts, hashes));
        assert(hasLog(infos, "J706F: controlled update-binary ZIP allowed"));
        assert(errors.empty());
        assert(parts.empty());
        assert(props.find("ro.boot.j706f_lab") == props.end());
    }

    // Standard update-binary ZIP on an unexpected device.
    resetAllow("OTHER");
    {
        ZipArchive zip;
        Package package;
        j706f::OtaPlan parts;
        addEntry(zip, UPDATE_BINARY_NAME, "updater");
        assert(!AllowControlledUpdater(&package, &zip, parts, hashes));
        assert(hasLog(errors, "J706F: ZIP installation denied on unexpected device"));
        assert(!hasLog(infos, "J706F: controlled update-binary ZIP allowed"));
        assert(parts.empty());
    }

    // Non-OTA ZIP without update-binary.
    resetAllow();
    {
        ZipArchive zip;
        Package package;
        j706f::OtaPlan parts;
        addEntry(zip, "META-INF/com/google/android/updater-script", "ui_print");
        assert(!AllowControlledUpdater(&package, &zip, parts, hashes));
        assert(!hasLog(infos, "J706F: controlled update-binary ZIP allowed"));
        assert(parts.empty());
    }

    // Any A/B OTA indicator is rejected, with or without update-binary.
    for (const char* indicator : {"payload.bin", "payload_properties.txt",
                                  "META-INF/com/android/metadata",
                                  "META-INF/com/android/metadata.pb"}) {
        for (bool withBinary : {false, true}) {
            resetAllow();
            ZipArchive zip;
            Package package;
            j706f::OtaPlan parts;
            if (withBinary) addEntry(zip, UPDATE_BINARY_NAME, "updater");
            addEntry(zip, indicator, "indicator-bytes");
            assert(!AllowControlledUpdater(&package, &zip, parts, hashes));
            assert(hasLog(errors, "J706F: unsupported OTA package layout"));
            assert(!hasLog(infos, "J706F: controlled update-binary ZIP allowed"));
            assert(parts.empty());
        }
    }

    // A valid A/B OTA envelope with allowlisted partitions is allowed on real J706F.
    resetAllow();
    {
        ZipArchive zip;
        Package package;
        j706f::OtaPlan parts;
        addValidOta(zip, package, "J706F");
        assert(AllowControlledUpdater(&package, &zip, parts, hashes));
        assert(hasLog(infos, "J706F: controlled A/B payload.bin OTA allowed"));
        assert(!hasLog(infos, "J706F: OTA envelope verified, installation disabled"));
        assert(!hasLog(infos, "J706F: controlled update-binary ZIP allowed"));
        assert(errors.empty());
        assert(parts.size() == 9 && parts[0].name == "boot");
    }

    // A valid A/B OTA envelope in lab mode stays read-only.
    resetAllow();
    props["ro.boot.serialno"] = "lab";
    props["ro.boot.j706f_lab"] = "1";
    {
        ZipArchive zip;
        Package package;
        j706f::OtaPlan parts;
        addValidOta(zip, package, "J706F");
        assert(!AllowControlledUpdater(&package, &zip, parts, hashes));
        assert(hasLog(infos, "J706F: OTA envelope verified, installation disabled"));
        assert(!hasLog(infos, "J706F: controlled A/B payload.bin OTA allowed"));
        assert(parts.empty());
    }

    // A/B OTA device check still rejects a foreign pre-device envelope.
    resetAllow();
    {
        ZipArchive zip;
        Package package;
        j706f::OtaPlan parts;
        addValidOta(zip, package, "OTHER");
        assert(!AllowControlledUpdater(&package, &zip, parts, hashes));
        assert(hasLog(errors, "J706F: OTA device mismatch"));
        assert(!hasLog(infos, "J706F: OTA envelope verified, installation disabled"));
        assert(!hasLog(infos, "J706F: controlled update-binary ZIP allowed"));
        assert(parts.empty());
    }

    // Unallowlisted or duplicate OTA partitions fail closed.
    for (const char* bad : {"xbl", "abl", "modem", "persist", "ssd", "keystore",
                            "userdata", "metadata", "misc"}) {
        resetAllow();
        ZipArchive zip;
        Package package;
        j706f::OtaPlan parts;
        addValidOta(zip, package, "J706F", bad);
        assert(!AllowControlledUpdater(&package, &zip, parts, hashes));
        assert(hasLog(errors, "J706F: invalid OTA payload"));
        assert(!hasLog(infos, "J706F: controlled A/B payload.bin OTA allowed"));
        assert(parts.empty());
    }
    resetAllow();
    {
        ZipArchive zip;
        Package package;
        j706f::OtaPlan parts;
        addValidOta(zip, package, "J706F", "boot");
        // Duplicate boot PartitionUpdate.
        zip.entries["payload.bin"].bytes = std::string();
        zip.entries.clear();
        std::string manifest("\x18\x80\x20", 3);
        manifest += makePartitionUpdate("boot");
        manifest += makePartitionUpdate("boot");
        std::string metadata = "CrAU";
        appendBe64(metadata, 2);
        appendBe64(metadata, manifest.size());
        appendBe32(metadata, 0);
        metadata += manifest;
        const std::string payload = metadata + std::string(150000, 'P');
        addEntry(zip, "payload.bin", payload);
        zip.entries["payload.bin"].offset = 0;
        package.data.assign(payload.begin(), payload.end());
        addEntry(zip, AB_OTA, makeOtaProps(payload, metadata));
        addEntry(zip, "META-INF/com/android/metadata",
                 "ota-type=AB\npre-device=J706F\n");
        assert(!AllowControlledUpdater(&package, &zip, parts, hashes));
        assert(hasLog(errors, "J706F: invalid OTA payload"));
        assert(parts.empty());
    }

    // OTA layout and installed-device-state metadata rejections.
    for (const char* extra : {"ota-type=BLOCK\n", "ota-wipe=yes\n",
                              "ota-downgrade=yes\n", "spl-downgrade=yes\n",
                              "retrofit-dynamic-partitions=yes\n",
                              "pre-device=J706F\n"}) {
        resetAllow();
        ZipArchive zip;
        Package package;
        j706f::OtaPlan parts;
        addValidOta(zip, package, "J706F");
        zip.entries["META-INF/com/android/metadata"].bytes =
            "ota-type=AB\npre-device=J706F\n" + std::string(extra);
        assert(!AllowControlledUpdater(&package, &zip, parts, hashes));
        assert(hasLog(errors, "J706F: unsupported OTA package layout"));
        assert(parts.empty());
    }
    for (const char* extra : {"pre-build=old\n", "pre-build-incremental=old\n",
                              "serialno=SYNTH\n"}) {
        resetAllow();
        ZipArchive zip;
        Package package;
        j706f::OtaPlan parts;
        addValidOta(zip, package, "J706F");
        zip.entries["META-INF/com/android/metadata"].bytes =
            "ota-type=AB\npre-device=J706F\n" + std::string(extra);
        assert(!AllowControlledUpdater(&package, &zip, parts, hashes));
        assert(hasLog(errors, "J706F: OTA requires installed device state"));
        assert(parts.empty());
    }
    // Corrupt payload hash and compressed payload are invalid OTA payloads.
    resetAllow();
    {
        ZipArchive zip;
        Package package;
        j706f::OtaPlan parts;
        addValidOta(zip, package, "J706F");
        package.data.back() = 'Q';
        assert(!AllowControlledUpdater(&package, &zip, parts, hashes));
        assert(hasLog(errors, "J706F: invalid OTA payload"));
        assert(parts.empty());
    }
    resetAllow();
    {
        ZipArchive zip;
        Package package;
        j706f::OtaPlan parts;
        addValidOta(zip, package, "J706F");
        zip.entries["payload.bin"].method = 1;
        assert(!AllowControlledUpdater(&package, &zip, parts, hashes));
        assert(hasLog(errors, "J706F: invalid OTA payload"));
        assert(parts.empty());
    }
    // Malformed manifest without a PartitionUpdate is rejected.
    resetAllow();
    {
        ZipArchive zip;
        Package package;
        j706f::OtaPlan parts;
        addValidOta(zip, package, "J706F");
        const std::string manifest("\x18\x80\x20", 3);
        std::string metadata = "CrAU";
        appendBe64(metadata, 2);
        appendBe64(metadata, manifest.size());
        appendBe32(metadata, 0);
        metadata += manifest;
        const std::string payload = metadata + std::string(150000, 'P');
        zip.entries.clear();
        addEntry(zip, "payload.bin", payload);
        zip.entries["payload.bin"].offset = 0;
        package.data.assign(payload.begin(), payload.end());
        addEntry(zip, AB_OTA, makeOtaProps(payload, metadata));
        addEntry(zip, "META-INF/com/android/metadata",
                 "ota-type=AB\npre-device=J706F\n");
        assert(!AllowControlledUpdater(&package, &zip, parts, hashes));
        assert(hasLog(errors, "J706F: invalid OTA payload"));
        assert(parts.empty());
    }

    // Mixed update-binary + payload.bin is always rejected as an OTA layout.
    resetAllow();
    {
        ZipArchive zip;
        Package package;
        j706f::OtaPlan parts;
        addValidOta(zip, package, "J706F");
        addEntry(zip, UPDATE_BINARY_NAME, "updater");
        assert(!AllowControlledUpdater(&package, &zip, parts, hashes));
        assert(hasLog(errors, "J706F: unsupported OTA package layout"));
        assert(!hasLog(infos, "J706F: controlled update-binary ZIP allowed"));
        assert(parts.empty());
    }
    return 0;
}
"""


RESTORE_HARNESS = r"""
#include <cassert>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

static int mountCalls = 0;
static bool mountResult = true;
static bool createOnMount = false;
static std::string createPath;
static std::vector<std::string> errors;

static void addLog(const char* fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    errors.push_back(buf);
}
#define LOGERR(...) addLog(__VA_ARGS__)

static bool Mount_Current_Storage(bool display) {
    assert(display);
    ++mountCalls;
    if (!mountResult) return false;
    if (createOnMount && mkdir(createPath.c_str(), 0700) != 0) return false;
    return true;
}

static bool RestoreGate(const std::string& Restore_Name) {
""" + RESTORE_GATE_FUNCTION + r"""
    return true;
}

static void resetGate(bool result, bool create, const std::string& path = "") {
    mountCalls = 0;
    mountResult = result;
    createOnMount = create;
    createPath = path;
    errors.clear();
}

static bool hasUnavailable() {
    return errors.size() == 1 &&
           errors[0].find("J706F: restore folder unavailable") != std::string::npos;
}

int main(int argc, char** argv) {
    assert(argc == 2);
    const std::string base = argv[1];
    const std::string existingDir = base + "/existing-dir";
    const std::string existingFile = base + "/existing-file";
    const std::string missingPath = base + "/missing";
    const std::string createdPath = base + "/created";
    assert(mkdir(existingDir.c_str(), 0700) == 0);
    int fd = open(existingFile.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600);
    assert(fd >= 0);
    assert(close(fd) == 0);

    // Existing directory skips Mount_Current_Storage(true).
    resetGate(true, false);
    assert(RestoreGate(existingDir));
    assert(mountCalls == 0 && errors.empty());

    // Existing regular file triggers mount, then fails closed.
    resetGate(true, false);
    assert(!RestoreGate(existingFile));
    assert(mountCalls == 1 && hasUnavailable());

    // Missing path triggers mount and fails closed if still missing.
    resetGate(true, false);
    assert(!RestoreGate(missingPath));
    assert(mountCalls == 1 && hasUnavailable());
    struct stat missingSt = {};
    assert(stat(missingPath.c_str(), &missingSt) != 0);

    // Missing path succeeds when the fallback mount creates the directory.
    resetGate(true, true, createdPath);
    assert(RestoreGate(createdPath));
    assert(mountCalls == 1 && errors.empty());
    struct stat createdSt = {};
    assert(stat(createdPath.c_str(), &createdSt) == 0 && S_ISDIR(createdSt.st_mode));

    // Failed fallback mount remains closed.
    resetGate(false, false);
    assert(!RestoreGate(missingPath));
    assert(mountCalls == 1);
    return 0;
}
"""


UPDATER = patch_live_text("+static int Run_Update_Binary(", "+namespace {")
RUN_WRAPPER, EXECUTOR = UPDATER.split("static int Execute_Update_Binary(", 1)

UPDATE_HARNESS = r"""
#include <cassert>
#include <mutex>
#include <string>
#include <vector>

enum zip_type { UPDATE_BINARY_ZIP_TYPE, AB_OTA_ZIP_TYPE, OTHER };
enum { INSTALL_SUCCESS, INSTALL_ERROR };
#define LOGERR(...) ((void)0)

static std::string events;
static bool preOk, postOk, unlockOk, relockOk, setupOk, prepareOk, markOk, activateOk, intact = true;
static bool EnforceProtectedPartitionsRo() {
    const bool first = events.empty();
    events += first ? "pre " : "post ";
    return first ? preOk : postOk;
}

#include "OtaProfiles.h"
namespace j706f {
struct OtaSlotTransaction {
    std::string token() const { return "test"; }
    bool retainedIntact() const { return intact; }
    std::string targetSlot() const { return "B"; }
    bool prepare(const OtaPlan&, std::string*) {
        events += "prepare ";
        return prepareOk;
    }
    bool markUnbootable(std::string*) {
        events += "mark ";
        return markOk;
    }
    bool activateVerified(std::string*) {
        events += "activate ";
        return activateOk;
    }
};
struct ScopedOtaSlotUnlock {
    bool unlock(const std::vector<std::string>& parts) {
        assert(parts.size() == 1 && parts.front() == "boot_b");
        events += "unlock ";
        return unlockOk;
    }
    bool relock() {
        events += "relock ";
        return relockOk;
    }
};
}

struct {
    void Sync_Active_Slot_Display(const std::string& slot) {
        assert(slot == "B");
        events += "display ";
    }
} PartitionManager;

// The patch contains only fragments of the executor. Simulate its setup
// return so the real wrapper must handle failures before a child exists.
static int Execute_Update_Binary(const char*, int*, zip_type, const std::string&, const std::string&) {
    events += "setup ";
    return setupOk ? INSTALL_SUCCESS : INSTALL_ERROR;
}

""" + RUN_WRAPPER + r"""

int main() {
    auto run = [](zip_type type, int expected, const char* trace) {
        events.clear();
        int wipe = 0;
        assert(Run_Update_Binary("test.zip", &wipe, type, {{"boot_b", 1, "mock"}}, "hashes") == expected);
        assert(events == trace);
    };
    preOk = postOk = unlockOk = relockOk = setupOk = prepareOk = markOk = activateOk = true;
    run(OTHER, INSTALL_ERROR, "");
    run(UPDATE_BINARY_ZIP_TYPE, INSTALL_SUCCESS, "pre setup post ");
    preOk = false;
    run(AB_OTA_ZIP_TYPE, INSTALL_ERROR, "pre ");
    preOk = true;
    prepareOk = false;
    run(AB_OTA_ZIP_TYPE, INSTALL_ERROR, "pre prepare relock post ");
    prepareOk = true;
    unlockOk = false;
    run(AB_OTA_ZIP_TYPE, INSTALL_ERROR, "pre prepare unlock relock post ");
    unlockOk = true;
    markOk = false;
    run(AB_OTA_ZIP_TYPE, INSTALL_ERROR, "pre prepare unlock mark relock post ");
    markOk = true;
    const char* ota = "pre prepare unlock mark setup relock post ";
    const char* verified = "pre prepare unlock mark setup relock post activate ";
    run(AB_OTA_ZIP_TYPE, INSTALL_SUCCESS, "pre prepare unlock mark setup relock post activate display ");
    activateOk = false;
    run(AB_OTA_ZIP_TYPE, INSTALL_ERROR, verified);
    activateOk = true;
    setupOk = false;
    run(AB_OTA_ZIP_TYPE, INSTALL_ERROR, ota);
    setupOk = true;
    relockOk = false;
    run(AB_OTA_ZIP_TYPE, INSTALL_ERROR, ota);
    relockOk = true;
    intact = false;
    run(AB_OTA_ZIP_TYPE, INSTALL_ERROR, ota);
    intact = true;
    postOk = false;
    run(AB_OTA_ZIP_TYPE, INSTALL_ERROR, ota);
}
"""


class Beta52PolicyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binaries = compile_harnesses(
            cls,
            enforce=(ENFORCE_HARNESS, ()),
            allow=(ALLOW_HARNESS, ("-lcrypto",)),
            restore=(RESTORE_HARNESS, ()),
            update=(UPDATE_HARNESS, ()),
        )

    def test_enforce_protected_partitions_harness(self):
        subprocess.run([self.binaries / "enforce"], check=True)

    def test_allow_controlled_updater_harness(self):
        subprocess.run([self.binaries / "allow"], check=True)

    def test_restore_storage_gate_source_and_harness(self):
        restore_added = patch_live_text(
            "int TWPartitionManager::Run_Restore",
            "int TWPartitionManager::Decrypt_Device",
        )
        self.assertIn(
            "lstat((Restore_Name + \"/.j706f-incomplete\").c_str(), &pending) == 0 || errno != ENOENT",
            restore_added,
        )
        self.assertIn('LOGERR("J706F: refusing interrupted backup set\\n");', restore_added)
        self.assertIn("IOCTL_Get_Block_Size()", restore_added)
        self.assertIn('LOGERR("J706F: raw restore size mismatch\\n");', restore_added)
        self.assertIn("lstat((Full_Filename + \".sha2\").c_str(), &st)", restore_added)
        self.assertIn('LOGERR("J706F: missing or invalid raw restore digest\\n");',
                      restore_added)
        self.assertIn("twrpDigestDriver::Check_Digest(Full_Filename)", restore_added)
        self.assertLess(
            restore_added.index(".j706f-incomplete"),
            restore_added.index("J706F: raw restore size mismatch"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([self.binaries / "restore", tmp], check=True)

    def test_run_update_binary_patch_invariants(self):
        wrapper = " ".join(RUN_WRAPPER.split())
        self.assertIn("ztype != UPDATE_BINARY_ZIP_TYPE && ztype != AB_OTA_ZIP_TYPE", wrapper)
        pre = wrapper.index("if (!EnforceProtectedPartitionsRo())")
        unlock = wrapper.index("otaGuard.unlock(")
        execute = wrapper.index("Execute_Update_Binary(")
        relock = wrapper.index("otaGuard.relock()")
        post = wrapper.index("= EnforceProtectedPartitionsRo()", relock)
        prepare = wrapper.index("transaction.prepare(")
        mark = wrapper.index("transaction.markUnbootable(")
        activate = wrapper.index("transaction.activateVerified(")
        display = wrapper.index("PartitionManager.Sync_Active_Slot_Display(")
        self.assertTrue(pre < prepare < unlock < mark < execute < relock < post < activate < display)

        executor = " ".join(EXECUTOR.split())
        self.assertNotIn("pipe(pipe_fd);", executor)
        for condition in (r"pipe\(pipe_fd\) != 0", "pid < 0"):
            self.assertRegex(executor, rf"if \({condition}\) \{{[^}}]*return INSTALL_ERROR;")
        self.assertLess(executor.index("pid < 0"), executor.index("waitpid(pid"))

        self.assertIn("!WIFEXITED(status) || WEXITSTATUS(status) != 0", executor)

        raw = patch_live_text("bool TWPartition::Raw_Read_Write(",
                              "uint64_t TWPartition::Get_Max_FileSize(")
        self.assertRegex(" ".join(raw.split()),
                         r"fstat\(dest_fd, &dst\) != 0 \|\| !S_ISBLK\(dst.st_mode\) \|\| "
                         r"dst.st_rdev != write_guard\.rdev\(\)\) \{[^}]*goto exit;")

    def test_run_update_binary_guard_harness(self):
        subprocess.run([self.binaries / "update"], check=True)


if __name__ == "__main__":
    unittest.main()
