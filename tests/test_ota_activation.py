"""Exercise the TeamWin sideload branches from the actual patch on a host."""
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_helpers import ROOT, compile_cpp
import verify_source


PLANS = r"""
#include "OtaProfiles.h"
static j706f::OtaPlan makePlan(bool full) {
    j706f::OtaPlan plan;
    for (const auto& pin : j706f::kRowTargets) {
        std::string raw;
        for (int i = 0; i < 64; i += 2)
            raw += char(std::stoi(std::string(pin.sha256 + i, 2), nullptr, 16));
        plan.push_back({pin.name, pin.bytes, raw});
    }
    if (full) {
        for (auto name : j706f::kRetainedNames)
            plan.push_back({name, 4096, std::string(32, 'x')});
    }
    return plan;
}
"""


class OtaActivationTest(unittest.TestCase):
    def test_engine_sideload(self):
        diff = (ROOT / "patches/update-engine.patch").read_text()
        live = "\n".join(line[1:] for line in diff.splitlines()
                         if line.startswith((" ", "+")) and not line.startswith("+++"))
        download = live[live.index("  if (!boot_control_->MarkSlotUnbootable"):
                        live.index("  StartDownloading();") + len("  StartDownloading();")]
        early = live[live.index("  j706f::OtaPlan approved;"):live.index("  partitions_.clear();")]
        verify = live[live.index("  j706f::OtaPlan verified;"):
                      live.index("  auto dynamic_control")]
        finish = live[live.index("  if (error_code == ErrorCode::kSuccess)"):
                      live.index("        // Schedules warm reset")]
        harness = PLANS + r"""
#include <cassert>
#include <cstdlib>
#include <string>
#include <vector>
#define __ANDROID_RECOVERY__
#define _UE_SIDELOAD
#include <sstream>
#define LOG(...) std::ostringstream()
namespace constants { constexpr bool kIsRecovery = true; }
enum class ErrorCode { kSuccess, kDownloadStateInitializationError, kDownloadManifestParseError,
                       kFilesystemVerifierError, kPostinstallRunnerError };
struct Part {
    std::string name;
    uint64_t target_size;
    std::string target_hash;
    std::string partition_name() const { return name; }
    bool has_old_partition_info() const { return false; }
    bool has_new_partition_info() const { return true; }
    const Part& new_partition_info() const { return *this; }
    uint64_t size() const { return target_size; }
    std::string hash() const { return target_hash; }
};
struct Action {
    struct Plan {
        unsigned source_slot = 0, target_slot = 1;
        bool is_rollback = false, powerwash_required = false, switch_slot_on_reboot = true;
        std::vector<Part> partitions;
    } install_plan_;
    struct Manifest {
        std::vector<Part> parts;
        bool partial = false;
        bool partial_update() const { return partial; }
        int minor_version() const { return 0; }
        const std::vector<Part>& partitions() const { return parts; }
    } manifest_;
    unsigned GetCurrentSlot() const { return 0; }
    bool prepare(ErrorCode* error) {
        Plan* install_plan_ = &this->install_plan_;
#ifdef __ANDROID_RECOVERY__
""" + early + r"""
        return true;
    }
    Action *boot_control_ = this, *processor_ = this;
    bool marked = false, started = false, finishOk = false, finished = false;
    ErrorCode result = ErrorCode::kSuccess;
    bool MarkSlotUnbootable(int slot) { assert(slot == 1); return marked; }
    void ActionComplete(Action*, ErrorCode error) { result = error; }
    void StartDownloading() { started = true; }
    Action* GetDynamicPartitionControl() { return this; }
    bool FinishUpdate(bool) { finished = true; return finishOk; }
    bool SetActiveBootSlot(int) { assert(false); }
    void download() {
""" + download + r"""
    }
    void check() {
#ifdef __ANDROID_RECOVERY__
""" + verify + r"""
        CompletePostinstall(ErrorCode::kSuccess);
    }
    void CompletePostinstall(ErrorCode error_code) {
""" + finish + r"""
                assert(false);
            }
        }
    }
    result = error_code;
    }
};
int main() {
    for (bool full : {false, true}) {
        Action a;
        const auto approved = makePlan(full);
        for (const auto& p : approved)
            a.manifest_.parts.push_back({p.name, p.size, p.hash});
        a.install_plan_.partitions = a.manifest_.parts;
        const auto token = j706f::otaPlanToken(approved, 1);
        assert(!token.empty());
        ErrorCode error{};
        unsetenv("J706F_OTA_PLAN");
        assert(!a.prepare(&error));
        setenv("J706F_OTA_PLAN", token.c_str(), 1);
        assert(a.prepare(&error));
        a.manifest_.partial = true;
        assert(!a.prepare(&error));
        a.manifest_.partial = false;
        a.manifest_.parts[0].target_hash[0] ^= 1;
        assert(!a.prepare(&error));
        a.manifest_.parts[0].target_hash[0] ^= 1;
        a.install_plan_.target_slot = 0;
        assert(!a.prepare(&error));
        a.install_plan_.target_slot = 1;
        a.download();
        assert(!a.started && a.result == ErrorCode::kDownloadStateInitializationError);
        a.marked = true;
        a.download();
        assert(a.started);
        a.check();
        assert(a.finished && a.result == ErrorCode::kPostinstallRunnerError);
        a.finished = false;
        a.finishOk = true;
        a.CompletePostinstall(ErrorCode::kFilesystemVerifierError);
        assert(!a.finished && a.result == ErrorCode::kFilesystemVerifierError);
        for (int i = 0; i < 6; ++i) {
            a.result = ErrorCode::kSuccess;
            a.finished = false;
            auto& parts = a.install_plan_.partitions;
            parts = a.manifest_.parts;
            if (i == 0) parts.back().target_size = 0;
            if (i == 1) parts.back().target_hash.clear();
            if (i == 2) parts.pop_back();
            if (i == 3) parts.back().name = "persist";
            if (i == 4) parts.back().name = "boot";
            if (i == 5) {
                parts.clear();
                for (const auto& p : makePlan(!full)) parts.push_back({p.name, p.size, p.hash});
            }
            a.check();
            assert(!a.finished && a.result == ErrorCode::kFilesystemVerifierError);
        }
        a.install_plan_.partitions = a.manifest_.parts;
        a.check();
        assert(a.finished && a.result == ErrorCode::kSuccess);
    }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "sideload"
            compile_cpp(harness, binary)
            subprocess.run([binary], check=True)

    def test_transaction_across_restart(self):
        # Run the actual transaction with the same sparse disks and fake UFS
        # ioctl as the lower-level tests. Replace only Android dependencies.
        from test_beta6_bootctrl import HARNESS
        header = (ROOT / "bootctrl/RealSlotControl.h").read_text()
        transaction = header[header.index("namespace j706f {"):]
        source = PLANS + HARNESS.replace("int main(", "int gptTests(") + r"""
#include <sys/file.h>
namespace android::base {
struct unique_fd {
    int fd;
    explicit unique_fd(int f = -1) : fd(f) {}
    ~unique_fd() { reset(-1); }
    void reset(int f) { if (fd >= 0) close(fd); fd = f; }
    bool ok() const { return fd >= 0; }
    int get() const { return fd; }
    int release() { return std::exchange(fd, -1); }
};
}
static bool compatible = true;
static int retainedVersion = 1;
namespace j706f {
using RetainedImage = int;
bool snapshotStockOta(uint32_t slot, std::vector<RetainedImage>& out) {
    assert(slot == 1);
    out = {1, 2, retainedVersion};
    return compatible;
}
}
// Count actual GPT writes, including any rewrite of identical bytes.
// fakeWriteCalls counts only UFS boot LUN changes.
static int gptWrites;
extern "C" ssize_t __real_pwrite(int, const void*, size_t, off_t);
extern "C" ssize_t __wrap_pwrite(int fd, const void* data, size_t size, off_t offset) {
    ++gptWrites;
    return __real_pwrite(fd, data, size, offset);
}
static std::string dir;
static bool populated;
static std::string property(const std::string& name) {
    if (name == "ro.boot.slot_suffix") return "_a";
    if (name == "ro.product.vendor.device") return "J706F";
    return "";
}
static bool lab() { return false; }
static bool slotPopulated(uint32_t target) { return target == 1 && populated; }
static int diskOpen(const std::string& path, int flags) {
    if (path == "mock-sg") return dup2(STDIN_FILENO, 77);
    assert(path == "/dev/block/sde" || path == "/dev/block/sda");
    return open((dir + path.substr(10)).c_str(), flags);
}
#define open diskOpen
#define findUfsScsiGenericNode(...) std::string("mock-sg")
""" + transaction + r"""
#undef findUfsScsiGenericNode
#undef open
int main(int argc, char** argv) {
    assert(argc == 2);
    dir = argv[1];
    const auto boot = dir + "/sde", secondary = dir + "/sda";
    std::string error;
    for (bool full : {false, true}) {
        writeRawImage(boot, makeSde());
        writeRawImage(secondary, makeSda());
        fakeLun = 1;
        gptWrites = fakeWriteCalls = 0;
        const auto parts = makePlan(full);
        if (!full) {
            j706f::OtaSlotTransaction incompatible;
            compatible = false;
            assert(!incompatible.prepare(parts, &error));
            assert(sameImage(readDiskImage(boot), makeSde()));
            compatible = true;
        }
        {
            j706f::OtaSlotTransaction ota;
            assert(!ota.prepare({{"boot", 1, "short"}}, &error));
            assert(sameImage(readDiskImage(boot), makeSde()));
            assert(ota.prepare(parts, &error));
            j706f::OtaSlotTransaction concurrent;
            assert(!concurrent.prepare(parts, &error));
            assert(!ota.activateVerified(&error));
            assert(gptWrites == 0 && fakeWriteCalls == 0);
            assert(sameImage(readDiskImage(boot), makeSde()));
            assert(sameImage(readDiskImage(secondary), makeSda()));
            assert(ota.markUnbootable(&error));
            assert(gptWrites > 0 && !ota.markUnbootable(&error));
            const int writesAfterMark = gptWrites;
            j706f::RealSlotControl hal;
            assert(hal.load(1, &error) && hal.mark(&error));
            assert(gptWrites == writesAfterMark);
            populated = true;
            assert(!hal.activateManual(&error));
            assert(error.find("OTA already running") != std::string::npos);
            assert(fakeWriteCalls == 0);
            // Simulated updater interruption. The parent state is discarded.
        }
        j706f::Slots slots{};
        assert(j706f::readRealSlots(0, slots) && slots.active == 0 &&
               slots.flags[1] == j706f::kUnbootable);
        populated = true;
        {
            j706f::RealSlotControl manual;
            assert(manual.load(1, &error));
            assert(!manual.activateManual(&error));
        }
        const auto marked = readDiskImage(boot);
        if (!full) {
            for (bool changed : {true, false}) {
                j706f::OtaSlotTransaction failed;
                assert(failed.prepare(parts, &error));
                assert(failed.markUnbootable(&error));
                if (changed) ++retainedVersion;
                else compatible = false;
                assert(!failed.retainedIntact());
                assert(!failed.activateVerified(&error));
                assert(sameImage(readDiskImage(boot), marked));
                assert(fakeWriteCalls == 0);
                compatible = true;
            }
        }
        // Recreate each durable prefix of the final GPT switch before the LUN
        // changes. Neither a torn pair nor a split across devices can start an OTA.
        GptDiskImage nextBoot, nextSecondary;
        assert(j706f::planSlotSwitch(marked, 1, true, nextBoot, &error,
                                    j706f::SwitchMode::kVerifiedOta) ==
               j706f::SwitchPlanStatus::kReady);
        assert(j706f::planSlotSwitch(makeSda(), 1, false, nextSecondary, &error) ==
               j706f::SwitchPlanStatus::kReady);
        // Both GPT pairs are individually valid but disagree on active slot.
        writeRawImage(secondary, nextSecondary);
        assert(!j706f::readRealSlots(0, slots));
        writeRawImage(secondary, makeSda());
        assert(j706f::readRealSlots(0, slots) && slots.active == 0);
        for (int stage = 1; stage <= 8; ++stage) {
            if (stage <= 4) writeStagedImage(boot, marked, nextBoot, stage);
            else writeStagedImage(secondary, makeSda(), nextSecondary, stage - 4);
            j706f::OtaSlotTransaction split;
            assert(!split.prepare(parts, &error));
            assert(fakeWriteCalls == 0);
        }
        writeRawImage(boot, marked);
        writeRawImage(secondary, makeSda());
        for (int i = 0; i < 5; ++i) {
            j706f::OtaSlotTransaction retry;
            assert(!retry.activateVerified(&error));
            assert(retry.prepare(parts, &error));
            assert(retry.markUnbootable(&error));
            populated = i != 0;
            if (i == 1) fakeLun = 2;
            if (i == 2) {
                auto changed = makeSda();
                changed.primary_entries[55] ^= 1;
                resealEntries(changed);
                writeRawImage(secondary, changed);
            }
            if (i == 3) fakeMode = FakeMode::kIgnoreWrite;
            assert(retry.activateVerified(&error) == (i == 4));
            assert(!retry.activateVerified(&error));
            if (i == 1) fakeLun = 1;
            if (i == 2) writeRawImage(secondary, makeSda());
            fakeMode = FakeMode::kNormal;
            if (i != 4) {
                assert(fakeLun == 1 && sameImage(readDiskImage(boot), marked));
                assert(sameImage(readDiskImage(secondary), makeSda()));
            }
        }
        assert(fakeLun == 2 && j706f::readRealSlots(0, slots));
        assert(slots.active == 1 && slots.current == 0 &&
               slots.flags[1] == j706f::kAbSlotActiveVal);
    }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "transaction"
            compile_cpp(source, binary, libs=("-lz", "-Wl,--wrap=ioctl", "-Wl,--wrap=pwrite"))
            subprocess.run([binary, tmp], check=True)

    def test_retained_hashes_and_locks(self):
        # Run the actual SHA-256 and BLKROGET checks on a small file with
        # simulated block geometry. The trusted prefix and full hash differ.
        header = (ROOT / "bootctrl/StockOta.h").read_text()
        source = r"""
#include "OtaProfiles.h"
#include <cassert>
#include <fcntl.h>
#include <linux/fs.h>
#include <openssl/evp.h>
#include <sys/stat.h>
#include <unistd.h>
namespace android::base {
struct unique_fd {
    int fd;
    explicit unique_fd(int f) : fd(f) {}
    ~unique_fd() { if (fd >= 0) close(fd); }
    bool ok() const { return fd >= 0; }
    int get() const { return fd; }
};
}
static int backing;
static int locked = 1;
static bool present = true;
static bool truncated = false;
static int blockOpen(const std::string& path, int flags) {
    assert(path == "/dev/block/by-name/vbmeta_b" && flags == (O_RDONLY | O_CLOEXEC));
    return present ? dup(backing) : -1;
}
static int blockStat(int, struct stat* st) {
    st->st_mode = S_IFBLK;
    st->st_rdev = 77;
    return 0;
}
static int blockIoctl(int, unsigned long op, void* arg) {
    assert(op == BLKROGET || op == BLKGETSIZE64);
    if (op == BLKROGET) *static_cast<int*>(arg) = locked;
    else *static_cast<uint64_t*>(arg) = truncated ? 8192 : 65536;
    return 0;
}
#define open blockOpen
#define fstat blockStat
#define ioctl blockIoctl
""" + header[header.index("namespace j706f {"):] + r"""
#undef open
int main(int argc, char** argv) {
    assert(argc == 2);
    backing = open(argv[1], O_CREAT | O_RDWR, 0600);
    assert(backing >= 0 && !ftruncate(backing, 65536));
    assert(pwrite(backing, "abc", 3, 0) == 3);
    const j706f::ImagePin pin{"vbmeta", 3,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"};
    j706f::RetainedImage initial{}, after{};
    assert(j706f::checkStockImage(pin, 1, &initial));
    assert(j706f::checkStockImage(pin, 1, &after) && initial == after);
    assert(pwrite(backing, "z", 1, 60000) == 1);
    assert(j706f::checkStockImage(pin, 1, &after) && !(initial == after));
    locked = 0;
    assert(!j706f::checkStockImage(pin, 1, &after));
    locked = 1;
    truncated = true;
    assert(!j706f::checkStockImage(pin, 1, &after));
    truncated = false;
    present = false;
    assert(!j706f::checkStockImage(pin, 1, &after));
    present = true;
    assert(pwrite(backing, "z", 1, 0) == 1);
    assert(!j706f::checkStockImage(pin, 1, &after));
    assert(!j706f::checkStockImage(pin, 1, nullptr));
    close(backing);
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "retained"
            compile_cpp(source, binary, libs=("-lcrypto",))
            subprocess.run([binary, Path(tmp) / "disk"], check=True)

    def test_image_requires_all_three_components(self):
        files = {
            verify_source.BOOT_HAL: (b'J706F: OTA mark rejected\0'
                                     b'J706F: OTA already running or lock unavailable'),
            'system/bin/recovery': b'J706F: verified OTA activation failed',
            'system/bin/update_engine_sideload': (
                b'J706F: refusing download without unbootable target\0'
                b'J706F: deferring activation to recovery'),
        }
        verify_source.check_ota_activation(files)
        with self.assertRaises(ValueError):
            verify_source.check_ota_activation({
                **files, verify_source.BOOT_HAL: b'J706F: OTA mark rejected'})
        for component in files:
            with self.subTest(component=component), self.assertRaises(ValueError):
                verify_source.check_ota_activation({**files, component: b''})
