"""Host tests for the Beta 6-3 wipe/format policy, tool and recovery guards."""

import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PATCH = (ROOT / "patches/super-size.patch").read_text()

PERMANENT = (
    "persist", "ssd", "keystore", "frp", "fpinfo", "lenovocust", "lenovoraw",
    "cdt", "ddr", "devinfo", "dip", "spunvm", "limits", "uefivarstore",
    "secdata", "modemst1", "modemst2", "fsg", "fsc",
)
OS_PARTITIONS = (
    "boot_a", "boot_b", "recovery_a", "recovery_b", "dtbo_a", "dtbo_b",
    "vbmeta_a", "vbmeta_b", "vbmeta_system_a", "vbmeta_system_b", "super",
)
ALL_33 = OS_PARTITIONS + ("metadata", "userdata", "misc") + PERMANENT


def write_fake_properties(directory):
    sys_dir = directory / "sys"
    sys_dir.mkdir(exist_ok=True)
    (sys_dir / "system_properties.h").write_text(
        "#pragma once\n"
        "#define PROP_VALUE_MAX 92\n"
        'extern "C" int __system_property_get(const char* name, char* value);\n'
    )


WIPE_HARNESS = r"""
#include <algorithm>
#include <cassert>
#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <linux/fs.h>
#include <map>
#include <set>
#include <string>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <unistd.h>
#include <vector>

static const char* const PERMANENT[] = {
    "persist", "ssd", "keystore", "frp", "fpinfo", "lenovocust", "lenovoraw",
    "cdt", "ddr", "devinfo", "dip", "spunvm", "limits", "uefivarstore",
    "secdata", "modemst1", "modemst2", "fsg", "fsc",
};
static const char* const OS_PARTS[] = {
    "boot_a", "boot_b", "recovery_a", "recovery_b", "dtbo_a", "dtbo_b",
    "vbmeta_a", "vbmeta_b", "vbmeta_system_a", "vbmeta_system_b", "super",
};
static const char* const ALL33[] = {
    "boot_a", "boot_b", "recovery_a", "recovery_b", "dtbo_a", "dtbo_b",
    "vbmeta_a", "vbmeta_b", "vbmeta_system_a", "vbmeta_system_b", "super",
    "metadata", "userdata", "misc", "persist", "ssd", "keystore", "frp",
    "fpinfo", "lenovocust", "lenovoraw", "cdt", "ddr", "devinfo", "dip",
    "spunvm", "limits", "uefivarstore", "secdata", "modemst1", "modemst2",
    "fsg", "fsc",
};

static std::map<std::string, std::string> props;
static std::map<std::string, dev_t> statDev;
static std::map<std::string, mode_t> statMode;
static std::map<int, std::string> fdPath;
static std::map<int, int> roState;
static std::vector<int> setValues;
static std::vector<int> getValues;
static std::vector<int> closedFds;
static std::vector<std::string> openedPaths;
static std::string lastOpenPath;
static std::string missingPath;
static std::string forceGetZeroPath;
static int lastOpenFlags = 0;
static int lastFd = -1;
static int openCalls = 0;
static int getCalls = 0;
static int nextFd = 100;
static bool failGet = false;
static bool forceUnlockedReadback = false;

static std::string canonical(const char* name) {
    return std::string("/dev/block/by-name/") + name;
}

extern "C" int __system_property_get(const char* name, char* value) {
    const auto it = props.find(name);
    const std::string v = it == props.end() ? std::string() : it->second;
    std::memcpy(value, v.c_str(), v.size() + 1);
    return static_cast<int>(v.size());
}

static int fake_open(const char* path, int flags, ...) {
    assert(flags == (O_RDONLY | O_CLOEXEC));
    ++openCalls;
    lastOpenPath = path;
    lastOpenFlags = flags;
    const std::string p(path);
    if (p == missingPath) {
        errno = ENOENT;
        return -1;
    }
    const int fd = nextFd++;
    fdPath[fd] = p;
    openedPaths.push_back(p);
    lastFd = fd;
    return fd;
}

static int fake_fstat(int fd, struct stat* st) {
    std::memset(st, 0, sizeof(*st));
    const auto it = fdPath.find(fd);
    if (it == fdPath.end()) return -1;
    const auto mode = statMode.find(it->second);
    st->st_mode = mode == statMode.end() ? S_IFBLK : mode->second;
    const auto dev = statDev.find(it->second);
    st->st_rdev = dev == statDev.end() ? static_cast<dev_t>(fd) : dev->second;
    return 0;
}

static int fake_stat(const char* path, struct stat* st) {
    std::memset(st, 0, sizeof(*st));
    const std::string p(path);
    const auto dev = statDev.find(p);
    if (dev == statDev.end()) return -1;
    const auto mode = statMode.find(p);
    st->st_mode = mode == statMode.end() ? S_IFBLK : mode->second;
    st->st_rdev = dev->second;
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
    ++getCalls;
    if (failGet) return -1;
    int value = forceUnlockedReadback ? 1 : roState[fd];
    if (it->second == forceGetZeroPath) value = 0;
    *arg = value;
    getValues.push_back(value);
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

#include "WipePolicy.h"

static void resetIo() {
    fdPath.clear();
    roState.clear();
    setValues.clear();
    getValues.clear();
    closedFds.clear();
    openedPaths.clear();
    lastOpenPath.clear();
    missingPath.clear();
    forceGetZeroPath.clear();
    lastOpenFlags = 0;
    lastFd = -1;
    openCalls = 0;
    getCalls = 0;
    nextFd = 100;
    failGet = false;
    forceUnlockedReadback = false;
}

static void baseSetup() {
    props.clear();
    statDev.clear();
    statMode.clear();
    props["ro.product.vendor.device"] = "J706F";
    for (size_t i = 0; i < sizeof(ALL33) / sizeof(ALL33[0]); ++i) {
        statDev[canonical(ALL33[i])] = static_cast<dev_t>(5000 + i);
    }
    resetIo();
}

static void setLab(bool on) {
    if (on) {
        props["ro.boot.serialno"] = "lab";
        props["ro.boot.j706f_lab"] = "1";
    } else {
        props.erase("ro.boot.serialno");
        props.erase("ro.boot.j706f_lab");
    }
}

static void expectUnlockRefused(const std::string& device) {
    resetIo();
    j706f::ScopedWipeUnlock guard;
    assert(!guard.unlock(device));
    assert(openCalls == 0);
    assert(setValues.empty());
    assert(closedFds.empty());
}

int main() {
    using namespace j706f;

    // isWipeAllowedBlock: only canonical userdata and metadata.
    baseSetup();
    assert(isWipeAllowedBlock("/dev/block/by-name/userdata"));
    assert(isWipeAllowedBlock("/dev/block/by-name/metadata"));
    assert(!isWipeAllowedBlock(""));
    assert(!isWipeAllowedBlock("/"));
    assert(!isWipeAllowedBlock("/dev/block/by-name/userdata/"));
    assert(!isWipeAllowedBlock("/dev/block/../block/by-name/userdata"));
    assert(!isWipeAllowedBlock("/tmp/userdata"));
    assert(!isWipeAllowedBlock("/dev/block/by-name/misc"));
    for (const char* part : PERMANENT) {
        assert(!isWipeAllowedBlock(canonical(part)));
    }
    for (const char* part : OS_PARTS) {
        assert(!isWipeAllowedBlock(canonical(part)));
    }
    for (const char* name : {"userdata", "metadata"}) {
        const std::string path = canonical(name);
        statMode[path] = S_IFREG;
        assert(!isWipeAllowedBlock(path));
        statMode.erase(path);
        const dev_t saved = statDev[path];
        statDev.erase(path);
        assert(!isWipeAllowedBlock(path));
        statDev[path] = saved;
    }
    // Any block alias to misc or a permanent partition is refused.
    for (const char* name : {"userdata", "metadata"}) {
        const std::string path = canonical(name);
        const dev_t saved = statDev[path];
        for (const char* blocked : {"misc", "persist", "ssd", "fsc"}) {
            statDev[path] = statDev[canonical(blocked)];
            assert(!isWipeAllowedBlock(path));
        }
        for (const char* part : PERMANENT) {
            statDev[path] = statDev[canonical(part)];
            assert(!isWipeAllowedBlock(path));
        }
        statDev[path] = statDev[canonical("misc")];
        assert(!isWipeAllowedBlock(path));
        statDev[path] = saved;
    }

    // ScopedWipeUnlock: userdata and metadata unlock and auto-relock.
    for (const char* name : {"userdata", "metadata"}) {
        const std::string device = canonical(name);
        baseSetup();
        {
            ScopedWipeUnlock guard;
            assert(guard.unlock(device));
            assert(openCalls == 1);
            assert(lastOpenPath == device);
            assert(lastOpenFlags == (O_RDONLY | O_CLOEXEC));
            assert(setValues.size() == 1 && setValues.back() == 0);
            assert(getCalls == 1 && getValues.back() == 0);
            assert(roState[lastFd] == 0);
            assert(closedFds.empty());
        }
        assert(setValues.size() == 2);
        assert(setValues[0] == 0 && setValues[1] == 1);
        assert(getCalls == 2 && getValues.back() == 1);
        assert(roState[lastFd] == 1);
        assert(closedFds.size() == 1);
    }
    baseSetup();
    {
        ScopedWipeUnlock guard;
        assert(guard.unlock(canonical("metadata")));
        assert(guard.relock());
        assert(setValues.size() == 2 && setValues[1] == 1);
        assert(getCalls == 2 && getValues.back() == 1);
        assert(roState[lastFd] == 1);
        assert(closedFds.size() == 1);
        assert(!guard.relock());
        assert(closedFds.size() == 1);
    }
    baseSetup();
    {
        ScopedWipeUnlock guard;
        assert(guard.unlock(canonical("userdata")));
        assert(!guard.unlock(canonical("metadata")));
        assert(openCalls == 1);
        assert(guard.relock());
    }

    // Refusals: lab, wrong device, protected/OS partitions and aliases.
    baseSetup();
    setLab(true);
    expectUnlockRefused(canonical("userdata"));
    setLab(false);
    baseSetup();
    props["ro.product.vendor.device"] = "OTHER";
    expectUnlockRefused(canonical("userdata"));
    baseSetup();
    expectUnlockRefused(canonical("misc"));
    for (const char* part : PERMANENT) {
        expectUnlockRefused(canonical(part));
    }
    for (const char* part : OS_PARTS) {
        expectUnlockRefused(canonical(part));
    }
    for (const char* name : {"userdata", "metadata"}) {
        const std::string path = canonical(name);
        for (const char* blocked : {"misc", "persist", "ssd", "keystore",
                                    "fsc"}) {
            baseSetup();
            statDev[path] = statDev[canonical(blocked)];
            expectUnlockRefused(path);
        }
        for (const char* part : PERMANENT) {
            baseSetup();
            statDev[path] = statDev[canonical(part)];
            expectUnlockRefused(path);
        }
    }

    // Readback failures re-lock before closing.
    for (int mode = 0; mode < 2; ++mode) {
        baseSetup();
        if (mode == 0) {
            forceUnlockedReadback = true;
        } else {
            failGet = true;
        }
        {
            ScopedWipeUnlock guard;
            assert(!guard.unlock(canonical("userdata")));
            assert(openCalls == 1);
            assert(setValues.size() == 2);
            assert(setValues[0] == 0 && setValues[1] == 1);
            assert(closedFds.size() == 1);
        }
        assert(setValues.size() == 2 && closedFds.size() == 1);
    }

    // verifyAll33ProtectedRo: success and per-partition faults.
    baseSetup();
    assert(verifyAll33ProtectedRo());
    assert(openCalls == 33);
    assert(closedFds.size() == 33);
    assert(setValues.size() == 33);
    for (int v : setValues) assert(v == 1);
    assert(getCalls == 33 && getValues.size() == 33);
    for (int v : getValues) assert(v == 1);
    std::set<std::string> expected;
    for (const char* part : ALL33) expected.insert(canonical(part));
    std::set<std::string> actual(openedPaths.begin(), openedPaths.end());
    assert(actual == expected);

    for (const char* missing : ALL33) {
        baseSetup();
        missingPath = canonical(missing);
        assert(!verifyAll33ProtectedRo());
        assert(openCalls == 33);
        assert(closedFds.size() == 32);
    }
    for (size_t i = 1; i < sizeof(ALL33) / sizeof(ALL33[0]); ++i) {
        baseSetup();
        statDev[canonical(ALL33[i])] = statDev[canonical(ALL33[0])];
        assert(!verifyAll33ProtectedRo());
        assert(openCalls == 33);
        assert(closedFds.size() == 33);
    }
    for (const char* notRo : ALL33) {
        baseSetup();
        forceGetZeroPath = canonical(notRo);
        assert(!verifyAll33ProtectedRo());
        assert(openCalls == 33);
        assert(getCalls == 33);
        assert(closedFds.size() == 33);
    }
    return 0;
}
"""


WIPE_FS_HARNESS = r"""
#include "WipePolicy.h"

#include <cassert>
#include <string>

int main(int argc, char** argv) {
    assert(argc == 3);
    const std::string root = argv[1];
    const std::string nonDir = argv[2];
    std::string err = "stale";
    assert(!j706f::wipeDirectoryPreservingMedia("", &err));
    assert(!err.empty());
    err.clear();
    assert(!j706f::wipeDirectoryPreservingMedia("/", &err));
    assert(!err.empty());
    err.clear();
    assert(!j706f::wipeDirectoryPreservingMedia(nonDir, &err));
    assert(!err.empty());
    err.clear();
    assert(j706f::wipeDirectoryPreservingMedia(root, &err));
    assert(err.empty());
    return 0;
}
"""


class Beta6WipePolicyTest(unittest.TestCase):
    def test_mocked_wipe_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            write_fake_properties(base)
            binary = base / "wipe_policy_test"
            subprocess.run(
                ["g++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                 "-I", str(ROOT / "bootctrl"), "-I", tmp,
                 "-x", "c++", "-", "-lcrypto", "-o", str(binary)],
                input=WIPE_HARNESS, text=True, check=True,
            )
            subprocess.run([str(binary)], check=True)

    def test_real_filesystem_wipe(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            write_fake_properties(base)
            binary = base / "wipe_fs_test"
            subprocess.run(
                ["g++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                 "-I", str(ROOT / "bootctrl"), "-I", tmp,
                 "-x", "c++", "-", "-o", str(binary)],
                input=WIPE_FS_HARNESS, text=True, check=True,
            )
            root = base / "root"
            (root / "media" / "0" / "DCIM").mkdir(parents=True)
            for directory in ("app", "system", "dalvik-cache"):
                (root / directory).mkdir()
            media_data = b"\x00keep-media-bytes\xff\n" * 128
            (root / "media" / "0" / "DCIM" / "keep.txt").write_bytes(media_data)
            (root / "media" / "0" / "other.bin").write_bytes(b"other")
            (root / "top.txt").write_bytes(b"remove")
            (root / "app" / "nested.txt").write_bytes(b"remove")
            (root / "system" / "file.txt").write_bytes(b"remove")
            (root / "dalvik-cache" / "cache").write_bytes(b"remove")
            sentinel = base / "outside-sentinel.txt"
            sentinel_data = b"outside-sentinel-must-survive"
            sentinel.write_bytes(sentinel_data)
            (root / "link_outside").symlink_to(sentinel)
            (root / "link_media").symlink_to(root / "media")
            non_dir = base / "not-a-directory"
            non_dir.write_bytes(b"file")

            subprocess.run([str(binary), str(root), str(non_dir)],
                           check=True)
            self.assertEqual(
                (root / "media" / "0" / "DCIM" / "keep.txt").read_bytes(),
                media_data)
            self.assertEqual((root / "media" / "0" / "other.bin").read_bytes(),
                             b"other")
            for name in ("app", "system", "dalvik-cache", "top.txt",
                         "link_outside", "link_media"):
                self.assertFalse(os.path.lexists(root / name), name)
            self.assertEqual(sorted(p.name for p in root.iterdir()), ["media"])
            self.assertTrue(sentinel.exists())
            self.assertEqual(sentinel.read_bytes(), sentinel_data)
            self.assertTrue(non_dir.exists())


class Beta6WipeSourceTest(unittest.TestCase):
    @staticmethod
    def between(start, end):
        first = PATCH.index(start)
        last = PATCH.index(end, first)
        return PATCH[first:last]

    def test_partition_guardrails(self):
        discard = self.between(
            "bool TWPartition::BlkDiscard() {",
            "bool TWPartition::Wipe(string New_File_System) {")
        for token in (
            "+	if (j706f::permanentProtectedBlock(Actual_Block_Device) || j706f::privateBlock(Actual_Block_Device)) {",
            '+		LOGERR("J706F: discard blocked on protected partition\\n");',
            "+		return false;",
        ):
            self.assertIn(token, discard)

        wipe = self.between(
            "bool TWPartition::Wipe(string New_File_System) {",
            "bool TWPartition::Restore(PartitionSettings")
        for token in (
            "j706f::permanentProtectedBlock(Mount_Point)",
            "j706f::permanentProtectedBlock(Primary_Block_Device)",
            "j706f::permanentProtectedBlock(Actual_Block_Device)",
            "j706f::privateBlock(Primary_Block_Device)",
            "j706f::privateBlock(Actual_Block_Device)",
            "j706f::privateMount(Mount_Point)",
            '+		LOGERR("J706F: wipe blocked on protected partition\\n");',
        ):
            self.assertIn(token, wipe)

        encryption = self.between(
            "bool TWPartition::Wipe_Encryption() {",
            "bool TWPartition::Raw_Read_Write(PartitionSettings")
        for token in (
            "j706f::permanentProtectedBlock(Mount_Point)",
            "j706f::permanentProtectedBlock(Primary_Block_Device)",
            "j706f::privateBlock(Mount_Point)",
            "j706f::privateBlock(Primary_Block_Device)",
            "j706f::privateMount(Mount_Point)",
            "j706f::privateMount(Primary_Block_Device)",
            '+		LOGERR("J706F: format encryption blocked on protected partition\\n");',
        ):
            self.assertIn(token, encryption)

    def test_partitionmanager_wipe_and_delegation(self):
        self.assertIn('#include "WipePolicy.h"', PATCH)
        first = self.between(
            "int TWPartitionManager::Wipe_By_Path(string Path) {",
            "int TWPartitionManager::Wipe_By_Path(string Path, string New_File_System) {")
        second = self.between(
            "int TWPartitionManager::Wipe_By_Path(string Path, string New_File_System) {",
            "int TWPartitionManager::Factory_Reset(void) {")
        for region in (first, second):
            for token in (
                "j706f::permanentProtectedBlock(Path)",
                "j706f::permanentProtectedBlock(Local_Path)",
                "j706f::privateBlock(Path)",
                "j706f::privateMount(Local_Path)",
                '+		LOGERR("J706F: wipe path blocked by protection policy\\n");',
                "+		return false;",
            ):
                self.assertIn(token, region)

        reset = self.between(
            "int TWPartitionManager::Factory_Reset(void) {",
            "int TWPartitionManager::Wipe_Dalvik_Cache(void) {")
        for token in (
            "if (j706f::lab()) {",
            'LOGERR("J706F: controlled factory reset denied in lab\\n");',
            "j706f::controlledFactoryReset(&err)",
            'LOGERR("J706F: controlled factory reset failed: %s\\n", err.c_str());',
        ):
            self.assertIn(token, reset)

        format_data = self.between(
            "int TWPartitionManager::Format_Data(void) {",
            "int TWPartitionManager::Wipe_Media_From_Data(void) {")
        for token in (
            "if (j706f::lab()) {",
            'LOGERR("J706F: controlled format data denied in lab\\n");',
            "j706f::controlledFormatData(&err)",
            'LOGERR("J706F: controlled format data failed: %s\\n", err.c_str());',
        ):
            self.assertIn(token, format_data)

    def test_version_tool_and_verifier_wiring(self):
        board = (ROOT / "BoardConfig.mk").read_text()
        self.assertRegex(board, r"TW_DEVICE_VERSION := J706F-(?:beta6-[3-9][0-9]*|v[0-9]+\.[0-9]+(?:\.[0-9]+)?)\n")

        verifier = (ROOT / "verify_source.py").read_text()
        choice_line = next(
            line for line in verifier.splitlines()
            if "parser.add_argument('--version'" in line
        )
        self.assertIn("'beta6-3'", choice_line)
        self.assertRegex(choice_line, r"default='(?:beta6-[3-9][0-9]*|v[0-9]+\.[0-9]+(?:\.[0-9]+)?)'")
        lines = verifier.splitlines()
        start = next(i for i, line in enumerate(lines)
                     if line.strip() == "if beta6 >= 3:")
        block = []
        for line in lines[start + 1:]:
            if line.strip() and len(line) - len(line.lstrip()) <= 4:
                break
            block.append(line)
        block_text = "\n".join(block)
        self.assertIn('tools += ("j706f-wipe",)', block_text)
        for marker in (
            "b'wipe_policy=ok'",
            "b'J706F: wipe blocked on protected partition'",
            "b'J706F: wipe path blocked by protection policy'",
            "b'J706F: controlled factory reset'",
            "b'J706F: controlled format data'",
        ):
            self.assertIn(marker, block_text)

        android_mk = (ROOT / "bootctrl/Android.mk").read_text()
        self.assertIn("LOCAL_MODULE := j706f-wipe", android_mk)
        self.assertIn("LOCAL_SRC_FILES := WipeTool.cpp", android_mk)
        module = android_mk.split("LOCAL_MODULE := j706f-wipe", 1)[1]
        module = module.split("include $(BUILD_EXECUTABLE)", 1)[0]
        self.assertIn("-Wall -Wextra -Werror -std=c++17", module)
        self.assertIn(
            "LOCAL_MODULE_PATH := $(TARGET_RECOVERY_ROOT_OUT)/system/bin",
            module)

        product = (ROOT / "twrp_J706F.mk").read_text()
        self.assertRegex(
            product, r"PRODUCT_PACKAGES\s*\+?=.*\bj706f-wipe\b")


if __name__ == "__main__":
    unittest.main()
