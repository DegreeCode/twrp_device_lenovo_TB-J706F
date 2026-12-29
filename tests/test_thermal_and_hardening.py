"""Host tests for thermal policy and recovery hardening."""

import hashlib
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from test_helpers import ROOT, compile_harnesses, make_elf, patch_live_text


THERMAL_HARNESS = r"""
#include "ThermalPolicy.h"
#include <atomic>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

// Advance the monotonic clock deterministically across the cache boundary.
static time_t nowSec = 100;
extern "C" int __wrap_clock_gettime(clockid_t clock, struct timespec* time) {
    assert(clock == CLOCK_MONOTONIC);
    *time = {nowSec, 0};
    return 0;
}

static void writeFile(const std::string& path, const std::string& text) {
    FILE* fp = std::fopen(path.c_str(), "wb");
    assert(fp != nullptr);
    assert(std::fwrite(text.data(), 1, text.size(), fp) == text.size());
    assert(std::fclose(fp) == 0);
}

static void makeZone(const std::string& root, int index,
                     const std::string& type, const std::string& temp) {
    const std::string dir = root + "/thermal_zone" + std::to_string(index);
    assert(mkdir(dir.c_str(), 0700) == 0);
    writeFile(dir + "/type", type + "\n");
    writeFile(dir + "/temp", temp + "\n");
}

int main(int argc, char** argv) {
    assert(argc == 2);
    const std::string base = argv[1];
    using namespace j706f;

    // Parsing: millidegrees, decidegrees, direct degrees, signs, leading zeros.
    int value = 0;
    assert(parseThermalTempC("37600\n", value) && value == 38);
    assert(parseThermalTempC("37400", value) && value == 37);
    assert(parseThermalTempC(" 37600 \n", value) && value == 38);
    assert(parseThermalTempC("-5400\n", value) && value == -5);
    assert(parseThermalTempC("08000", value) && value == 8);
    assert(parseThermalTempC("376", value) && value == 38);
    assert(parseThermalTempC("374", value) && value == 37);
    assert(parseThermalTempC("-200", value) && value == -20);
    assert(parseThermalTempC("37", value) && value == 37);
    assert(parseThermalTempC("149", value) && value == 149);
    assert(parseThermalTempC("-40000", value) && value == -40);
    assert(parseThermalTempC("150000", value) && value == 150);
    assert(parseThermalTempC("150", value) && value == 15);
    for (const char* bad : {"", "   ", "abc", "37000x", "37000 1", "0x9000",
                            "--5", "37000.0", "151000", "-41000",
                            "999999999999999999999999"}) {
        value = 1234;
        assert(!parseThermalTempC(bad, value));
        assert(value == 1234);
    }

    // Zone classification.
    assert(isCpuThermalZoneType("cpu-1-0-usr\n"));
    assert(isCpuThermalZoneType("cpu-1-1-usr"));
    assert(isCpuThermalZoneType("cpuss-0-usr"));
    assert(isCpuThermalZoneType("cpu-0-0-usr"));
    assert(isCpuThermalZoneType("cpu-2-usr"));
    for (const char* bad : {"pm6150-tz", "pm6150l-tz", "cpu-1-0-step",
                            "cpu-1-0-lowf", "bcl0", "ibat", "vbat", "skin",
                            "xo-0", ""}) {
        assert(!isCpuThermalZoneType(bad));
    }
    assert(isDummyThermalZoneType("pm6150-tz\n"));
    assert(isDummyThermalZoneType("pm6150l-tz"));
    assert(!isDummyThermalZoneType("cpu-1-0-usr"));

    // Numeric zone discovery prefers cpuss-*-usr over noisy per-core hotspots
    // and excludes pm6150-tz and non-CPU zones.
    const std::string root = base + "/thermal";
    assert(mkdir(root.c_str(), 0700) == 0);
    makeZone(root, 0, "pm6150-tz", "37000");
    makeZone(root, 1, "cpu-0-0-usr", "30000");
    makeZone(root, 2, "cpuss-0-usr", "30200");
    makeZone(root, 3, "cpu-1-1-step", "90000");
    makeZone(root, 4, "skin", "90000");
    makeZone(root, 5, "cpuss-1-usr", "31400");
    makeZone(root, 10, "cpu-1-0-usr", "45000");  // noisy big-core spike ignored
    makeZone(root, 20, "bcl0", "90000");
    const auto paths = discoverCpuThermalPaths(root);
    assert(paths.size() == 2);
    assert(paths[0] == root + "/thermal_zone2/temp");
    assert(paths[1] == root + "/thermal_zone5/temp");

    CpuThermalMonitor monitor(root);
    assert(monitor.hasSensor());
    // Mean of 30200 and 31400 = 30800 mC -> 31 C (45 C big-core spike ignored).
    assert(monitor.readTempC(value) && value == 31);
    // Transient 45 C single-sample spike on cpuss is damped by EMA + +-3 C clamp.
    writeFile(root + "/thermal_zone2/temp", "45000\n");
    writeFile(root + "/thermal_zone5/temp", "45000\n");
    assert(monitor.readTempC(value, true) && value >= 33 && value <= 34);
    // Sustained 45 C converges smoothly upward to 45 C.
    for (int step = 0; step < 15; ++step) {
        assert(monitor.readTempC(value, true));
    }
    assert(value == 45);
    // Returning to 30 C cools smoothly without wild jumps.
    writeFile(root + "/thermal_zone2/temp", "30000\n");
    writeFile(root + "/thermal_zone5/temp", "30000\n");
    assert(monitor.readTempC(value, true) && value >= 42 && value < 45);
    writeFile(root + "/thermal_zone2/temp", "garbage\n");
    writeFile(root + "/thermal_zone5/temp", "37600x\n");
    // Neither subsystem sensor is usable. The remaining core median is 37.5 C.
    assert(monitor.readTempC(value, true) && value < 42);
    CpuThermalMonitor fallback(root);
    assert(fallback.readTempC(value) && value == 38);
    writeFile(root + "/thermal_zone1/temp", "invalid");
    assert(unlink((root + "/thermal_zone10/temp").c_str()) == 0);
    assert(!monitor.readTempC(value, true));
    writeFile(root + "/thermal_zone5/temp", "32000");
    assert(monitor.readTempC(value, true) && value == 32);

    // When no cpuss-*-usr exists, fallback uses median of cpu-*-usr (spike-proof).
    const std::string coreOnly = base + "/core_only";
    assert(mkdir(coreOnly.c_str(), 0700) == 0);
    makeZone(coreOnly, 1, "cpu-0-0-usr", "30000");
    makeZone(coreOnly, 2, "cpu-0-1-usr", "31000");
    makeZone(coreOnly, 10, "cpu-1-0-usr", "45000");
    const auto corePaths = discoverCpuThermalPaths(coreOnly);
    assert(corePaths.size() == 3);
    assert(corePaths[0] == coreOnly + "/thermal_zone1/temp");
    assert(corePaths[1] == coreOnly + "/thermal_zone2/temp");
    assert(corePaths[2] == coreOnly + "/thermal_zone10/temp");
    CpuThermalMonitor coreMon(coreOnly);
    assert(coreMon.readTempC(value) && value == 31);  // median ignores 45 C outlier
    writeFile(coreOnly + "/thermal_zone1/temp", "-5400\n");
    writeFile(coreOnly + "/thermal_zone2/temp", "0\n");
    writeFile(coreOnly + "/thermal_zone10/temp", "08000\n");
    CpuThermalMonitor negMon(coreOnly);
    assert(negMon.readTempC(value) && value == 0);

    // A pm6150-tz thermal_zone0 fallback must not masquerade as a CPU sensor.
    const std::string dummyRoot = base + "/dummy";
    assert(mkdir(dummyRoot.c_str(), 0700) == 0);
    makeZone(dummyRoot, 0, "pm6150-tz", "37000");
    CpuThermalMonitor dummy(dummyRoot, dummyRoot + "/thermal_zone0/temp");
    assert(!dummy.hasSensor());
    int sentinel = -999;
    assert(!dummy.readTempC(sentinel));
    assert(sentinel == -999);

    const std::string dummyLRoot = base + "/dummy_l";
    assert(mkdir(dummyLRoot.c_str(), 0700) == 0);
    makeZone(dummyLRoot, 3, "pm6150l-tz", "37000");
    CpuThermalMonitor dummyL(dummyLRoot, dummyLRoot + "/thermal_zone3/temp");
    assert(!dummyL.hasSensor());
    assert(!dummyL.readTempC(sentinel));

    // A thermal_zone* fallback without a readable sibling type fails closed.
    const std::string noTypeRoot = base + "/notype";
    assert(mkdir(noTypeRoot.c_str(), 0700) == 0);
    const std::string noTypeZone = noTypeRoot + "/thermal_zone7";
    assert(mkdir(noTypeZone.c_str(), 0700) == 0);
    writeFile(noTypeZone + "/temp", "37000\n");
    CpuThermalMonitor noTypeMon(noTypeRoot, noTypeZone + "/temp");
    assert(!noTypeMon.hasSensor());
    sentinel = -999;
    assert(!noTypeMon.readTempC(sentinel));
    assert(sentinel == -999);

    // Non-thermal fallback remains usable when no CPU zones exist.
    const std::string fallbackOnly = base + "/fallback";
    assert(mkdir(fallbackOnly.c_str(), 0700) == 0);
    writeFile(fallbackOnly + "/temp", "42000\n");
    CpuThermalMonitor fallbackMon(fallbackOnly, fallbackOnly + "/temp");
    assert(fallbackMon.hasSensor());
    assert(fallbackMon.readTempC(value) && value == 42);

    // Monotonic TTL cache returns the previous reading until it expires.
    const std::string cacheRoot = base + "/cache";
    assert(mkdir(cacheRoot.c_str(), 0700) == 0);
    makeZone(cacheRoot, 1, "cpu-1-0-usr", "37000");
    CpuThermalMonitor cacheMon(cacheRoot, "", 1.0);
    assert(cacheMon.readTempC(value) && value == 37);
    writeFile(cacheRoot + "/thermal_zone1/temp", "42000\n");
    assert(cacheMon.readTempC(value) && value == 37);
    ++nowSec;
    // After TTL expiry, EMA moves smoothly upward from 37 C (38-39 C).
    assert(cacheMon.readTempC(value) && value > 37 && value <= 40);

    // Rediscover once when every cached CPU zone read fails.
    const std::string rediscover = base + "/rediscover";
    assert(mkdir(rediscover.c_str(), 0700) == 0);
    makeZone(rediscover, 1, "cpu-1-0-usr", "30000");
    CpuThermalMonitor rediscoverMon(rediscover, "", 0.0);
    assert(rediscoverMon.readTempC(value, true) && value == 30);
    assert(unlink((rediscover + "/thermal_zone1/temp").c_str()) == 0);
    makeZone(rediscover, 5, "cpuss-0-usr", "41000");
    assert(rediscoverMon.readTempC(value, true) && value >= 33 && value <= 41);

    // Concurrent readTempC calls are serialized and remain consistent.
    const std::string threadedRoot = base + "/threaded";
    assert(mkdir(threadedRoot.c_str(), 0700) == 0);
    makeZone(threadedRoot, 1, "cpu-1-0-usr", "37600");
    CpuThermalMonitor threadedMon(threadedRoot, "", 0.0);
    std::atomic<int> failures{0};
    constexpr int kThreads = 8;
    constexpr int kIterations = 200;
    std::thread workers[kThreads];
    for (int i = 0; i < kThreads; ++i) {
        workers[i] = std::thread([&, i]() {
            for (int iter = 0; iter < kIterations; ++iter) {
                int temp = 0;
                if (!threadedMon.readTempC(temp, ((i + iter) & 1) != 0) ||
                    temp != 38) {
                    ++failures;
                }
            }
        });
    }
    for (auto& worker : workers) worker.join();
    assert(failures.load() == 0);
    return 0;
}
"""


RECOVERY_MOCK_HARNESS = r"""
#include <cassert>
#include <cstdarg>
#include <cstring>
#include <fcntl.h>
#include <linux/fs.h>
#include <map>
#include <string>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <unistd.h>
#include <vector>

static std::map<std::string, std::string> props;
static std::map<std::string, dev_t> statDev;
static std::map<int, std::string> fdPath;
static std::map<int, int> roState;
static std::vector<int> setValues;
static std::vector<int> getValues;
static std::vector<int> closedFds;
static bool failGet = false;
static dev_t openRdevBootA = 200;
static int nextFd = 50;

extern "C" int __system_property_get(const char* name, char* value) {
    const auto it = props.find(name);
    const std::string v = it == props.end() ? std::string() : it->second;
    std::memcpy(value, v.c_str(), v.size() + 1);
    return static_cast<int>(v.size());
}

static int fake_open(const char* path, int flags, ...) {
    assert(flags == (O_RDONLY | O_CLOEXEC));
    const int fd = nextFd++;
    fdPath[fd] = path;
    return fd;
}

static int fake_fstat(int fd, struct stat* st) {
    std::memset(st, 0, sizeof(*st));
    const auto it = fdPath.find(fd);
    if (it == fdPath.end()) return -1;
    st->st_mode = S_IFBLK;
    const auto dev = statDev.find(it->second);
    dev_t rdev = dev == statDev.end() ? static_cast<dev_t>(fd) : dev->second;
    if (it->second == "/dev/block/by-name/boot_a") rdev = openRdevBootA;
    st->st_rdev = rdev;
    return 0;
}

static int fake_stat(const char* path, struct stat* st) {
    std::memset(st, 0, sizeof(*st));
    const auto it = statDev.find(path);
    if (it == statDev.end()) return -1;
    st->st_mode = S_IFBLK;
    st->st_rdev = it->second;
    return 0;
}

static int fake_ioctl(int fd, unsigned long request, int* arg) {
    const auto it = fdPath.find(fd);
    assert(it != fdPath.end());
    if (request == BLKROSET) {
        setValues.push_back(*arg);
        roState[fd] = *arg;
        return 0;
    }
    assert(request == BLKROGET);
    if (failGet) return -1;
    *arg = roState[fd];
    getValues.push_back(*arg);
    return 0;
}

static int fake_close(int fd) {
    closedFds.push_back(fd);
    fdPath.erase(fd);
    return 0;
}

#define open fake_open
#define fstat fake_fstat
#define stat(...) fake_stat(__VA_ARGS__)
#define ioctl fake_ioctl
#define close fake_close

#include "RecoveryPolicy.h"

static void resetIo() {
    fdPath.clear();
    roState.clear();
    setValues.clear();
    getValues.clear();
    closedFds.clear();
    failGet = false;
    openRdevBootA = 200;
    nextFd = 50;
}

int main() {
    using namespace j706f;
    props["ro.product.vendor.device"] = "J706F";
    props["ro.boot.slot_suffix"] = "_a";
    statDev["/dev/block/by-name/boot_a"] = 200;
    const char* protectedNames[] = {
        "persist", "ssd", "keystore", "frp", "fpinfo", "lenovocust",
        "lenovoraw", "cdt", "ddr", "devinfo", "dip", "spunvm", "limits",
        "uefivarstore", "secdata", "modemst1", "modemst2", "fsg", "fsc",
        "userdata", "metadata", "misc",
    };
    dev_t dev = 500;
    for (const char* name : protectedNames) {
        statDev[std::string("/dev/block/by-name/") + name] = dev++;
    }

    // Post-open fstat sees a protected block alias even if pre-open stat did not.
    resetIo();
    openRdevBootA = statDev["/dev/block/by-name/persist"];
    {
        ScopedBlockWriteUnlock guard;
        assert(!guard.unlock("/boot", "/dev/block/by-name/boot_a"));
        assert(guard.rdev() == 0);
        assert(closedFds.size() == 1);
        assert(setValues.empty());
    }

    // Successful unlock records rdev and clears it on relock.
    resetIo();
    {
        ScopedBlockWriteUnlock guard;
        assert(guard.unlock("/boot", "/dev/block/by-name/boot_a"));
        assert(guard.rdev() == 200);
        assert(setValues.size() == 1 && setValues[0] == 0);
        assert(guard.relock());
        assert(guard.rdev() == 0);
        assert(setValues.size() == 2 && setValues[1] == 1);
        assert(closedFds.size() == 1);
    }

    // BLKROGET failure during unlock re-locks before closing.
    resetIo();
    failGet = true;
    {
        ScopedBlockWriteUnlock guard;
        assert(!guard.unlock("/boot", "/dev/block/by-name/boot_a"));
        assert(guard.rdev() == 0);
        assert(setValues.size() == 2);
        assert(setValues[0] == 0 && setValues[1] == 1);
        assert(closedFds.size() == 1);
    }
    return 0;
}
"""


RECOVERY_HASH_HARNESS = r"""
#include "RecoveryPolicy.h"
#include <cassert>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <unistd.h>

extern "C" int __system_property_get(const char* name, char* value) {
    if (std::strcmp(name, "ro.product.vendor.device") == 0) {
        std::strcpy(value, "J706F");
        return 5;
    }
    if (std::strcmp(name, "ro.boot.slot_suffix") == 0) {
        std::strcpy(value, "_a");
        return 2;
    }
    value[0] = '\0';
    return 0;
}

int main(int argc, char** argv) {
    assert(argc == 3);
    const int fd = open(argv[1], O_RDONLY | O_CLOEXEC);
    assert(fd >= 0);
    struct stat st{};
    assert(fstat(fd, &st) == 0);
    const std::string record = j706f::rawRecord("/boot", fd);
    assert(close(fd) == 0);
    assert(record.find("partition=boot_a\n") != std::string::npos);
    assert(record.find("bytes=" + std::to_string(st.st_size) + "\n") !=
           std::string::npos);
    assert(record.find(std::string("sha256=") + argv[2] + "\n") !=
           std::string::npos);
    return 0;
}
"""


ROM_PROFILE_HARNESS = r"""
#include "RomProfile.h"
#include <cassert>
#include <string>

static void rejected(const std::string& root, const std::string& rel,
                     const char* label) {
    std::string err;
    assert(!verifyArm64ElfUnderRoot(root, rel, &err));
    (void)label;
    assert(!err.empty());
}

int main(int argc, char** argv) {
    assert(argc == 2);
    const std::string root = argv[1];

    std::string err;
    assert(verifyArm64ElfUnderRoot(root, "valid64", &err));
    rejected(root, "trunc20", "truncated ELF");
    rejected(root, "bad_type", "ET_REL ELF");
    rejected(root, "no_phdr", "zero program headers");
    rejected(root, "bad_phdr", "program headers outside file");
    rejected(root, "overflow_phdr", "overflowing program header offset");

    std::string text;
    assert(j706f_rom_profile_detail::readTextFile(root + "/small.txt", text));
    assert(text == "hello\n");
    assert(j706f_rom_profile_detail::readTextFile(root + "/exact.txt", text));
    assert(text.size() == j706f_rom_profile_detail::kMaxTextFileBytes);
    assert(!j706f_rom_profile_detail::readTextFile(root + "/big.txt", text));
    assert(text.empty());
    return 0;
}
"""


class ThermalAndHardeningTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binaries = compile_harnesses(
            cls,
            thermal=(THERMAL_HARNESS, ("-pthread", "-Wl,--wrap=clock_gettime")),
            recovery=(RECOVERY_MOCK_HARNESS, ("-lcrypto",)),
            raw_hash=(RECOVERY_HASH_HARNESS, ("-lcrypto",)),
            profile=(ROM_PROFILE_HARNESS, ()),
        )

    def test_thermal_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([self.binaries / "thermal", tmp], check=True)

    def test_recovery_policy_rdev_and_raw_hash(self):
        subprocess.run([self.binaries / "recovery"], check=True)
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            payload = bytes(((i * 31 + 7) & 0xFF) for i in range(600000))
            data_file = base / "boot.img"
            data_file.write_bytes(payload)
            expected = hashlib.sha256(payload).hexdigest()
            subprocess.run([self.binaries / "raw_hash", data_file, expected], check=True)

    def test_rom_profile_elf_and_text_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "valid64").write_bytes(make_elf())
            (base / "trunc20").write_bytes(make_elf()[:20])
            (base / "bad_type").write_bytes(make_elf(e_type=1))
            (base / "no_phdr").write_bytes(make_elf(phnum=0))
            (base / "bad_phdr").write_bytes(
                make_elf(phoff=64, phentsize=56, phnum=1, size=64))
            (base / "overflow_phdr").write_bytes(
                make_elf(phoff=(1 << 64) - 8, phentsize=56, phnum=1,
                         size=64))
            (base / "small.txt").write_text("hello\n")
            (base / "exact.txt").write_bytes(
                b"A" * (2 * 1024 * 1024))
            (base / "big.txt").write_bytes(
                b"B" * (2 * 1024 * 1024 + 1))
            subprocess.run([self.binaries / "profile", base], check=True)

    def test_virt_health_version_case(self):
        check = (ROOT / "tests/virt/check.sh").read_text()
        match = re.search(
            r'case "\$\(getprop ro\.twrp\.version\)" in\s*\n\s*(.*?)\)\s*\n',
            check,
        )
        self.assertIsNotNone(match)
        pattern = match.group(1).strip()

        def matched(version):
            script = f'case "$1" in {pattern}) echo match;; *) echo no;; esac'
            output = subprocess.check_output(
                ["sh", "-c", script, "sh", version], text=True)
            return output.strip() == "match"

        for version in (
            "3.7.1_12-J706F-v1.0",
            "3.7.1_12-J706F-beta4-4",
            "3.7.1_12-J706F-beta6-3",
            "3.7.1_12-J706F-v1.1",
        ):
            self.assertTrue(matched(version), version)
        self.assertFalse(matched("3.7.1_12-J706F-beta1-4"))

    def test_board_and_patch_thermal_policy(self):
        board = (ROOT / "BoardConfig.mk").read_text()
        self.assertRegex(
            board,
            r"(?m)^TW_CUSTOM_CPU_TEMP_PATH := "
            r"/sys/class/thermal/thermal_zone24/temp\n",
        )
        self.assertNotIn('TW_CUSTOM_CPU_TEMP_PATH := "', board)
        patch = patch_live_text("diff --git a/data.cpp", "diff --git a/gui/action.cpp")
        self.assertIn('#include "ThermalPolicy.h"', patch)
        self.assertIn("J706F: CPU thermal sensor ready", patch)
        self.assertIn("getJ706FCpuThermalMonitor", patch)
        self.assertIn("value = std::to_string(temp_c);", patch)
        self.assertNotIn("TWFunc::to_string(temp_c)", patch)


if __name__ == "__main__":
    unittest.main()
