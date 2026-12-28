"""Exercise the TeamWin sideload branches from the actual patch on a host."""
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_helpers import ROOT, compile_cpp
import verify_source


class OtaActivationTest(unittest.TestCase):
    def test_engine_sideload(self):
        diff = (ROOT / "patches/update-engine.patch").read_text()
        live = "\n".join(line[1:] for line in diff.splitlines()
                         if line.startswith((" ", "+")) and not line.startswith("+++"))
        download = live[live.index("  if (!boot_control_->MarkSlotUnbootable"):
                        live.index("  StartDownloading();") + len("  StartDownloading();")]
        verify = live[live.index("  if (constants::kIsRecovery)"):
                      live.index("  auto dynamic_control")]
        finish = live[live.index("  if (error_code == ErrorCode::kSuccess)"):
                      live.index("        // Schedules warm reset")]
        harness = r"""
#include <cassert>
#include <string>
#include <vector>
#define _UE_SIDELOAD
#include <sstream>
#define LOG(...) std::ostringstream()
namespace constants { constexpr bool kIsRecovery = true; }
enum class ErrorCode { kSuccess, kDownloadStateInitializationError,
                       kFilesystemVerifierError, kPostinstallRunnerError };
struct Part {
    int target_size = 1;
    std::string target_hash = std::string(32, 'x');
};
struct Action {
    struct Plan {
        int target_slot = 1;
        bool is_rollback = false, powerwash_required = false, switch_slot_on_reboot = true;
        std::vector<Part> partitions = std::vector<Part>(9);
    } install_plan_;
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
    Action a;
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
    auto& parts = a.install_plan_.partitions;
    parts.back().target_size = 0;
    a.check();
    assert(!a.finished && a.result == ErrorCode::kFilesystemVerifierError);
    parts.back().target_size = 1;
    parts.back().target_hash.clear();
    a.check();
    assert(!a.finished && a.result == ErrorCode::kFilesystemVerifierError);
    parts.pop_back();
    a.check();
    assert(!a.finished && a.result == ErrorCode::kFilesystemVerifierError);
    parts.emplace_back();
    a.check();
    assert(a.finished && a.result == ErrorCode::kSuccess);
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
        source = HARNESS.replace("int main(", "int gptTests(") + r"""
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
    writeRawImage(boot, makeSde());
    writeRawImage(secondary, makeSda());
    std::string error;
    const std::vector<std::string> parts = {
        "boot", "recovery", "dtbo", "vbmeta", "vbmeta_system",
        "product", "system", "system_ext", "vendor"};
    {
        j706f::OtaSlotTransaction ota;
        assert(!ota.begin({"boot"}, &error));
        assert(sameImage(readDiskImage(boot), makeSde()));
        assert(ota.begin(parts, &error));
        j706f::OtaSlotTransaction concurrent;
        assert(!concurrent.begin(parts, &error));
        j706f::RealSlotControl hal;
        assert(hal.load(1, &error) && hal.mark(&error));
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
    // Recreate each durable prefix of the final GPT switch before the LUN
    // changes. Neither a torn pair nor a split across devices can start an OTA.
    GptDiskImage nextBoot, nextSecondary;
    assert(j706f::planSlotSwitch(marked, 1, true, nextBoot, &error,
                                j706f::SwitchMode::kVerifiedOta) ==
           j706f::SwitchPlanStatus::kReady);
    assert(j706f::planSlotSwitch(makeSda(), 1, false, nextSecondary, &error) ==
           j706f::SwitchPlanStatus::kReady);
    for (int stage = 1; stage <= 8; ++stage) {
        if (stage <= 4) writeStagedImage(boot, marked, nextBoot, stage);
        else writeStagedImage(secondary, makeSda(), nextSecondary, stage - 4);
        j706f::OtaSlotTransaction split;
        assert(!split.begin(parts, &error));
        assert(fakeWriteCalls == 0);
    }
    writeRawImage(boot, marked);
    writeRawImage(secondary, makeSda());
    for (int i = 0; i < 5; ++i) {
        j706f::OtaSlotTransaction retry;
        assert(!retry.activateVerified(&error));
        assert(retry.begin(parts, &error));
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
"""
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "transaction"
            compile_cpp(source, binary, libs=("-lz", "-Wl,--wrap=ioctl"))
            subprocess.run([binary, tmp], check=True)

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
