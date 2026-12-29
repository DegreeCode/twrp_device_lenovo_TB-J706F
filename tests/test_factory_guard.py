"""Verify the recovery guard without opening devices or running a vendor binary."""

import re
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from audit_factory import FACTORY, ORIGINAL, check_policy
from audit_qsee import policy_names

PATCH = (ROOT / "patches/super-size.patch").read_text()
NAMES = policy_names(PATCH)


class FactoryGuard(unittest.TestCase):
    def test_coverage(self):
        self.assertEqual(len(NAMES), 33)
        self.assertEqual(set(NAMES), ORIGINAL | FACTORY)
        check_policy(NAMES, NAMES)
        for name in NAMES:
            with self.subTest(name=name), self.assertRaises(ValueError):
                check_policy([n for n in NAMES if n != name], NAMES)
        with self.assertRaises(ValueError):
            check_policy(NAMES + ["ssd"], NAMES)
        for path in ("recovery/root/j706f-security.sh", "tests/virt/setup.sh", "tests/virt/check.sh"):
            source = (ROOT / path).read_text().replace("\\\n", " ")
            loops = re.findall(r"for (?:part|p) in (boot_a boot_b recovery_a .*?); do", source)
            self.assertEqual(len(loops), 2 if path.endswith("/check.sh") else 1)
            for items in loops:
                self.assertCountEqual(items.split(), NAMES)
        for table in ("recovery.fstab", "twrp.fstab"):
            fstab = (ROOT / "recovery" / table).read_text()
            for name in FACTORY:
                self.assertNotIn("/by-name/" + name, fstab)
            for name in ("userdata", "metadata"):
                self.assertNotIn("/by-name/" + name, fstab)
            if table == "twrp.fstab":
                self.assertNotIn("/misc", fstab)

    def test_mocked_partition_io(self):
        # Use the actual added function and private-path checks with in-memory
        # fake descriptors. There are no live block or property operations.
        start = PATCH.index("+static bool ProtectJ706FPartitions()")
        end = PATCH.index("\n+}", start) + 3
        func = "\n".join(s[1:] for s in PATCH[start:end].splitlines())
        policy = (ROOT / "bootctrl/RecoveryPolicy.h").read_text()
        paths = policy[policy.index("inline bool privateMount"):policy.index("inline bool lab()")]
        harness = r"""
#include <algorithm>
#include <cassert>
#include <cerrno>
#include <fcntl.h>
#include <linux/fs.h>
#include <string>
#include <sys/stat.h>
#include <vector>
static std::vector<std::string> names;
static std::string fault;
static int readbacks;
static int fake_open(const char* path, int flags) {
    assert(flags == (O_RDONLY | O_CLOEXEC));
    const std::string name(path);
    if (fault=="missing" && name=="/dev/block/by-name/ssd") {
        errno=ENOENT;
        return -1;
    }
    names.push_back(name);
    return names.size();
}
static int fake_fstat(int fd, struct stat* st) {
    st->st_mode = fd==16 && fault=="regular" ? S_IFREG : S_IFBLK;
    st->st_rdev = fd==16 && fault=="alias" ? 1 : fd;
    return 0;
}
static int fake_stat(const char* path, struct stat* st) {
    auto at=std::find(names.begin(), names.end(), path);
    if (std::string(path)=="/virtual/alias") at=std::find(names.begin(), names.end(), "/dev/block/by-name/ssd");
    if (at==names.end()) return -1;
    return fake_fstat(at-names.begin()+1, st);
}
static int fake_ioctl(int fd, unsigned long op, int* flag) {
    if (op==BLKROSET) {
        assert(*flag==1);
        return fd==16 && fault=="set" ? -1 : 0;
    }
    assert(op==BLKROGET);
    readbacks++;
    *flag=!(fd==16 && fault=="unlocked");
    return fd==16 && fault=="get" ? -1 : 0;
}
#define LOGINFO(...) ((void)0)
#define LOGERR(...) ((void)0)
#define usleep(...) ((void)0)
#define close(...) ((void)0)
#define open fake_open
#define fstat fake_fstat
#define stat(...) fake_stat(__VA_ARGS__)
#define ioctl fake_ioctl
""" + func + "\n" + paths + r"""
int main() {
    assert(ProtectJ706FPartitions() && readbacks==33);
    assert(privateBlock("/virtual/alias"));
    assert(!privateBlock("/dev/block/by-name/boot_a"));
    assert(privateMount("/mnt/vendor/persist/drm"));
    assert(privateMount("/lenovocust/subdir"));
    assert(!privateMount("/database"));
    for (const char* label : {LABELS}) assert(privateBlock(label));
    for (const char* reason : {"missing","regular","alias","set","get","unlocked"}) {
        names.clear();
        readbacks=0;
        fault=reason;
        assert(!ProtectJ706FPartitions());
        assert(names.back()=="/dev/block/by-name/fsc");
        assert(readbacks>=32);
    }
}
""".replace("LABELS", ",".join('"' + n + '"' for n in sorted(FACTORY)))
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "guard"
            subprocess.run(["g++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                            "-x", "c++", "-", "-o", binary], input=harness, text=True, check=True)
            subprocess.run([binary], check=True)


if __name__ == "__main__":
    unittest.main()
