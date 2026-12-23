"""Host tests for the Beta 5-1 controlled raw-write policy and image headers."""

from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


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


if __name__ == "__main__":
    unittest.main()
