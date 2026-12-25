"""Host tests for the Beta 5-1 / Beta 5-2 controlled-write, partition and ZIP policies."""

from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PATCH = (ROOT / "patches/super-size.patch").read_text()


def patch_added(start_marker, end_marker):
    """Return an inclusive contiguous added-code region from the patch."""
    start = PATCH.index(start_marker)
    end = PATCH.index(end_marker, start) + len(end_marker)
    lines = PATCH[start:end].splitlines()
    assert all(line.startswith("+") for line in lines), "markers must select added lines"
    return "\n".join(line[1:] for line in lines)


def patch_added_between(start_marker, end_marker):
    """Return added code between two added-line markers, excluding the end marker."""
    start = PATCH.index(start_marker)
    end = PATCH.index(end_marker, start)
    lines = PATCH[start:end].splitlines()
    assert all(line.startswith("+") for line in lines), "markers must select added lines"
    return "\n".join(line[1:] for line in lines)


def patch_added_region(start_marker, end_marker):
    """Return only added lines within a patch region with mixed context."""
    start = PATCH.index(start_marker)
    end = PATCH.index(end_marker, start)
    return "\n".join(line[1:] for line in PATCH[start:end].splitlines()
                     if line.startswith("+"))


def patch_reconstructed(start_marker, end_marker):
    """Return patch context and added lines between markers as source text."""
    start = PATCH.index(start_marker)
    end = PATCH.index(end_marker, start)
    lines = []
    for line in PATCH[start:end].splitlines():
        if line.startswith(("@@", "diff --git", "index ")):
            continue
        if line.startswith(("+", " ", "-")):
            lines.append(line[1:])
        else:
            lines.append(line)
    return "\n".join(lines)


ENFORCE_FUNCTION = patch_added(
    "+bool EnforceProtectedPartitionsRo() {",
    "+\treturn ok;\n+}",
)
ALLOW_FUNCTIONS = (
    patch_added_between("+using Fields = std::map", "+bool EnforceProtectedPartitionsRo() {")
    + "\n"
    + patch_added_between("+bool AllowControlledUpdater(", "+}  // namespace")
)
RESTORE_GATE_START = "+\tstruct stat restore_dir = {};"
_restore_log = '+\t\t\tLOGERR("J706F: restore folder unavailable\\n");'
RESTORE_GATE_END = "\n+\t}"
_restore_start = PATCH.index(RESTORE_GATE_START)
_restore_log_at = PATCH.index(_restore_log, _restore_start)
_restore_end = PATCH.index(RESTORE_GATE_END, _restore_log_at) + len(RESTORE_GATE_END)
RESTORE_GATE_FUNCTION = "\n".join(
    line[1:] for line in PATCH[_restore_start:_restore_end].splitlines()
)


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
            inc = Path(tmp) / "sys"
            inc.mkdir()
            (inc / "system_properties.h").write_text(
                "#pragma once\n"
                "#define PROP_VALUE_MAX 92\n"
                'extern "C" int __system_property_get(const char* name, char* value);\n'
            )
            binary = Path(tmp) / "policy_test"
            subprocess.run(
                ["g++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                 "-I", str(ROOT / "bootctrl"), "-I", tmp,
                 "-x", "c++", "-", "-lcrypto", "-o", str(binary)],
                input=HARNESS, text=True, check=True,
            )
            subprocess.run([str(binary)], check=True)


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
            // Every remaining partition is still inspected before returning false.
            for (size_t i = target + 1; i < 33; ++i) {
                assert(openedPaths[i] == expectedPath(i));
            }
            assert(openedPaths.back() == "/dev/block/by-name/super");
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
    // Standard update-binary ZIP on J706F without lab mode.
    resetAllow();
    {
        ZipArchive zip;
        Package package;
        std::vector<std::string> parts;
        addEntry(zip, UPDATE_BINARY_NAME, "updater");
        assert(AllowControlledUpdater(&package, &zip, parts));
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
        std::vector<std::string> parts;
        addEntry(zip, UPDATE_BINARY_NAME, "updater");
        assert(!AllowControlledUpdater(&package, &zip, parts));
        assert(hasLog(errors, "J706F: ZIP installation denied on unexpected device"));
        assert(!hasLog(infos, "J706F: controlled update-binary ZIP allowed"));
        assert(parts.empty());
    }

    // Non-OTA ZIP without update-binary.
    resetAllow();
    {
        ZipArchive zip;
        Package package;
        std::vector<std::string> parts;
        addEntry(zip, "META-INF/com/google/android/updater-script", "ui_print");
        assert(!AllowControlledUpdater(&package, &zip, parts));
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
            std::vector<std::string> parts;
            if (withBinary) addEntry(zip, UPDATE_BINARY_NAME, "updater");
            addEntry(zip, indicator, "indicator-bytes");
            assert(!AllowControlledUpdater(&package, &zip, parts));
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
        std::vector<std::string> parts;
        addValidOta(zip, package, "J706F");
        assert(AllowControlledUpdater(&package, &zip, parts));
        assert(hasLog(infos, "J706F: controlled A/B payload.bin OTA allowed"));
        assert(!hasLog(infos, "J706F: OTA envelope verified, installation disabled"));
        assert(!hasLog(infos, "J706F: controlled update-binary ZIP allowed"));
        assert(errors.empty());
        assert(parts.size() == 1 && parts[0] == "boot");
    }

    // A valid A/B OTA envelope in lab mode stays read-only.
    resetAllow();
    props["ro.boot.serialno"] = "lab";
    props["ro.boot.j706f_lab"] = "1";
    {
        ZipArchive zip;
        Package package;
        std::vector<std::string> parts;
        addValidOta(zip, package, "J706F");
        assert(!AllowControlledUpdater(&package, &zip, parts));
        assert(hasLog(infos, "J706F: OTA envelope verified, installation disabled"));
        assert(!hasLog(infos, "J706F: controlled A/B payload.bin OTA allowed"));
        assert(parts.empty());
    }

    // A/B OTA device check still rejects a foreign pre-device envelope.
    resetAllow();
    {
        ZipArchive zip;
        Package package;
        std::vector<std::string> parts;
        addValidOta(zip, package, "OTHER");
        assert(!AllowControlledUpdater(&package, &zip, parts));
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
        std::vector<std::string> parts;
        addValidOta(zip, package, "J706F", bad);
        assert(!AllowControlledUpdater(&package, &zip, parts));
        assert(hasLog(errors, "J706F: invalid OTA payload"));
        assert(!hasLog(infos, "J706F: controlled A/B payload.bin OTA allowed"));
        assert(parts.empty());
    }
    resetAllow();
    {
        ZipArchive zip;
        Package package;
        std::vector<std::string> parts;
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
        assert(!AllowControlledUpdater(&package, &zip, parts));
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
        std::vector<std::string> parts;
        addValidOta(zip, package, "J706F");
        zip.entries["META-INF/com/android/metadata"].bytes =
            "ota-type=AB\npre-device=J706F\n" + std::string(extra);
        assert(!AllowControlledUpdater(&package, &zip, parts));
        assert(hasLog(errors, "J706F: unsupported OTA package layout"));
        assert(parts.empty());
    }
    for (const char* extra : {"pre-build=old\n", "pre-build-incremental=old\n",
                              "serialno=SYNTH\n"}) {
        resetAllow();
        ZipArchive zip;
        Package package;
        std::vector<std::string> parts;
        addValidOta(zip, package, "J706F");
        zip.entries["META-INF/com/android/metadata"].bytes =
            "ota-type=AB\npre-device=J706F\n" + std::string(extra);
        assert(!AllowControlledUpdater(&package, &zip, parts));
        assert(hasLog(errors, "J706F: OTA requires installed device state"));
        assert(parts.empty());
    }
    // Corrupt payload hash and compressed payload are invalid OTA payloads.
    resetAllow();
    {
        ZipArchive zip;
        Package package;
        std::vector<std::string> parts;
        addValidOta(zip, package, "J706F");
        package.data.back() = 'Q';
        assert(!AllowControlledUpdater(&package, &zip, parts));
        assert(hasLog(errors, "J706F: invalid OTA payload"));
        assert(parts.empty());
    }
    resetAllow();
    {
        ZipArchive zip;
        Package package;
        std::vector<std::string> parts;
        addValidOta(zip, package, "J706F");
        zip.entries["payload.bin"].method = 1;
        assert(!AllowControlledUpdater(&package, &zip, parts));
        assert(hasLog(errors, "J706F: invalid OTA payload"));
        assert(parts.empty());
    }
    // Malformed manifest without a PartitionUpdate is rejected.
    resetAllow();
    {
        ZipArchive zip;
        Package package;
        std::vector<std::string> parts;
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
        assert(!AllowControlledUpdater(&package, &zip, parts));
        assert(hasLog(errors, "J706F: invalid OTA payload"));
        assert(parts.empty());
    }

    // Mixed update-binary + payload.bin is always rejected as an OTA layout.
    resetAllow();
    {
        ZipArchive zip;
        Package package;
        std::vector<std::string> parts;
        addValidOta(zip, package, "J706F");
        addEntry(zip, UPDATE_BINARY_NAME, "updater");
        assert(!AllowControlledUpdater(&package, &zip, parts));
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


class Beta52PolicyTest(unittest.TestCase):
    def _compile_run(self, source, extra=(), libs=(), args=()):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "beta52_test"
            subprocess.run(
                ["g++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                 *extra, "-x", "c++", "-", *libs, "-o", str(binary)],
                input=source, text=True, check=True,
            )
            subprocess.run([str(binary), *args], check=True)

    def test_enforce_protected_partitions_harness(self):
        self.assertIn("J706F: cannot enforce read-only protection on %s",
                      ENFORCE_FUNCTION)
        self.assertIn('"J706F permanent protected partition count"', ENFORCE_FUNCTION)
        self.assertIn('"J706F protected partition total"', ENFORCE_FUNCTION)
        self._compile_run(ENFORCE_HARNESS)

    def test_allow_controlled_updater_harness(self):
        for marker in (
            "J706F: controlled update-binary ZIP allowed",
            "J706F: ZIP installation denied on unexpected device",
            "J706F: OTA envelope verified, installation disabled",
            "J706F: controlled A/B payload.bin OTA allowed",
            "J706F: OTA device mismatch",
            "J706F: unsupported OTA package layout",
        ):
            self.assertIn(marker, ALLOW_FUNCTIONS)
        with tempfile.TemporaryDirectory() as tmp:
            inc = Path(tmp) / "sys"
            inc.mkdir()
            (inc / "system_properties.h").write_text(
                "#pragma once\n"
                "#define PROP_VALUE_MAX 92\n"
                'extern "C" int __system_property_get(const char* name, char* value);\n'
            )
            binary = Path(tmp) / "allow_test"
            subprocess.run(
                ["g++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                 "-Wno-deprecated-declarations",
                 "-I", str(ROOT / "bootctrl"), "-I", tmp,
                 "-x", "c++", "-", "-lcrypto", "-o", str(binary)],
                input=ALLOW_HARNESS, text=True, check=True,
            )
            subprocess.run([str(binary)], check=True)

    def test_restore_storage_gate_source_and_harness(self):
        restore_added = patch_added_region(
            "int TWPartitionManager::Run_Restore",
            "int TWPartitionManager::Decrypt_Device",
        )
        self.assertIn(
            "const bool restore_exists = stat(Restore_Name.c_str(), &restore_dir) == 0 &&",
            restore_added,
        )
        self.assertIn("S_ISDIR(restore_dir.st_mode);", restore_added)
        self.assertIn('LOGERR("J706F: restore folder unavailable\\n");', restore_added)
        gate_at = restore_added.index("const bool restore_exists = stat(")
        mount_at = restore_added.index("if (!Mount_Current_Storage(true))", gate_at)
        second_stat_at = restore_added.index(
            "stat(Restore_Name.c_str(), &restore_dir) != 0", mount_at)
        unavailable_at = restore_added.index("J706F: restore folder unavailable")
        self.assertLess(gate_at, mount_at)
        self.assertLess(mount_at, second_stat_at)
        self.assertLess(second_stat_at, unavailable_at)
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
            self._compile_run(RESTORE_HARNESS, args=(tmp,))

    def test_run_update_binary_patch_invariants(self):
        updater = patch_reconstructed(
            "static int Run_Update_Binary(const char *path, int* wipe_cache, zip_type ztype,\n",
            "\n+namespace {",
        )
        denied_at = updater.index(
            "if (ztype != UPDATE_BINARY_ZIP_TYPE && ztype != AB_OTA_ZIP_TYPE)")
        pre_log_at = updater.index("J706F: non-updater ZIP execution denied")
        pre_check_at = updater.index("if (!EnforceProtectedPartitionsRo())")
        pre_fail_log_at = updater.index(
            "J706F: partition protection check failed before ZIP install")
        guard_at = updater.index("j706f::ScopedOtaSlotUnlock otaGuard;")
        unlock_at = updater.index("otaGuard.unlock(otaPartitions)")
        pipe_at = updater.index("pipe(pipe_fd);")
        self.assertLess(denied_at, pre_log_at)
        self.assertLess(pre_log_at, pre_check_at)
        self.assertLess(pre_check_at, pre_fail_log_at)
        self.assertLess(pre_fail_log_at, guard_at)
        self.assertLess(guard_at, unlock_at)
        self.assertLess(unlock_at, pipe_at)
        self.assertIn("J706F: OTA slot unlock failed", updater)
        self.assertIn("J706F: OTA slot relock failed", updater)

        wait_at = updater.index("int waitrc = TWFunc::Wait_For_Child")
        ota_relock_at = updater.index("otaGuard.relock();", wait_at)
        relock_at = updater.index(
            "const bool relocked = EnforceProtectedPartitionsRo();", wait_at)
        post_log_at = updater.index(
            "J706F: partition protection check failed after ZIP install", relock_at)
        waitrc_at = updater.index("if (waitrc != 0)", wait_at)
        self.assertLess(wait_at, ota_relock_at)
        self.assertLess(ota_relock_at, relock_at)
        self.assertLess(relock_at, post_log_at)
        self.assertLess(post_log_at, waitrc_at)
        self.assertIn(
            "const bool relocked = EnforceProtectedPartitionsRo();\n"
            "\tif (!relocked) {\n"
            "\t\tLOGERR(\"J706F: partition protection check failed after ZIP install\\n\");\n"
            "\t\treturn INSTALL_ERROR;\n"
            "\t}\n"
            "\tif (!otaRelocked)\n"
            "\t\treturn INSTALL_ERROR;\n"
            "\tif (waitrc != 0)",
            updater,
        )

    def test_version_and_verifier_invariants(self):
        board = (ROOT / "BoardConfig.mk").read_text()
        self.assertRegex(
            board,
            r"TW_DEVICE_VERSION := J706F-(?:beta5-2|beta6-[0-9]+|v[0-9]+\.[0-9]+(?:\.[0-9]+)?)\n",
        )
        self.assertNotIn("TW_DEVICE_VERSION := J706F-beta5-1", board)
        verifier = (ROOT / "verify_source.py").read_text()
        self.assertRegex(verifier, r"default='(?:beta5-2|beta6-[0-9]+|v[0-9]+\.[0-9]+(?:\.[0-9]+)?)'")
        choice_line = next(
            line for line in verifier.splitlines()
            if "parser.add_argument('--version'" in line
        )
        self.assertIn("'beta5-2'", choice_line)
        self.assertIn(
            'beta5 = int(args.version.rsplit("-", 1)[1]) if args.version.startswith("beta5-") else 0',
            verifier,
        )
        lines = verifier.splitlines()
        beta52_index = next(
            i for i, line in enumerate(lines) if line.strip() == "if beta5 >= 2:"
        )
        block = []
        for line in lines[beta52_index + 1:]:
            if line.strip() and len(line) - len(line.lstrip()) <= 4:
                break
            block.append(line)
        beta52_block = "\n".join(block)
        for marker in (
            "b'J706F: restore folder unavailable'",
            "b'J706F: controlled update-binary ZIP allowed'",
            "b'J706F: partition protection check failed before ZIP install'",
            "b'J706F: partition protection check failed after ZIP install'",
            "b'J706F: non-updater ZIP execution denied'",
        ):
            self.assertIn(marker, beta52_block)
        beta51_blocks = []
        for beta51_index, line in enumerate(lines):
            if line.strip() != "if beta5 >= 1:":
                continue
            beta51_block = []
            for body_line in lines[beta51_index + 1:]:
                if body_line.strip() and len(body_line) - len(body_line.lstrip()) <= 4:
                    break
                beta51_block.append(body_line)
            beta51_blocks.append("\n".join(beta51_block))
        self.assertTrue(any(
            "b'J706F: flashed verified image to '" in block and
            "b'J706F: restored verified raw partition '" in block
            for block in beta51_blocks
        ))


if __name__ == "__main__":
    unittest.main()
