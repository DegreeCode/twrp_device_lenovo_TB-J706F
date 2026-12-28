#define LOG_TAG "J706F-BootControl"
#include "LabGpt.h"
#include <errno.h>
#include "RecoveryPolicy.h"
#include "SlotProbe.h"
#include "RealSlotControl.h"

#include <android-base/unique_fd.h>
#include <linux/magic.h>
#include <memory>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <sys/vfs.h>

#include <android/hardware/boot/1.2/IBootControl.h>
#include <fcntl.h>
#include <hidl/HidlLazyUtils.h>
#include <hidl/HidlTransportSupport.h>
#include <log/log.h>
#include <sys/system_properties.h>
#include <unistd.h>

namespace {
using android::hardware::Return;
using android::hardware::Void;
using android::hardware::boot::V1_0::BoolResult;
using android::hardware::boot::V1_0::CommandResult;
using android::hardware::boot::V1_1::MergeStatus;
using android::hardware::boot::V1_2::IBootControl;

constexpr char kModel[] = "/tmp/j706f-gpt";
constexpr char kStage[] = "/tmp/j706f-gpt.new";

bool laboratory() {
    char serial[PROP_VALUE_MAX]{}, mode[PROP_VALUE_MAX]{};
    struct statfs fs{};
    struct stat st{};
    return __system_property_get("ro.boot.serialno", serial) && !strcmp(serial, "lab") &&
        __system_property_get("ro.boot.j706f_lab", mode) && !strcmp(mode, "1") &&
        !statfs("/tmp", &fs) && fs.f_type == TMPFS_MAGIC &&
        lstat("/dev/block/sde", &st) < 0 && errno == ENOENT;
}

bool readModel(j706f::LabDisk& disk) {
    android::base::unique_fd fd(open(kModel, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    struct stat st{};
    struct statfs fs{};
    return fd.ok() && !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == 0 &&
        st.st_nlink == 1 && st.st_size == static_cast<off_t>(disk.size()) &&
        !fstatfs(fd, &fs) && fs.f_type == TMPFS_MAGIC &&
        TEMP_FAILURE_RETRY(read(fd, disk.data(), disk.size())) == ssize_t(disk.size());
}

bool populated(uint32_t target) {
    return j706f::validSlotBootHeaders(target) && j706f::superSlotPopulated(target);
}

// Publish both GPT copies together only after the staged RAM file reads back
// byte-for-byte. Any earlier failure leaves the original file intact.
bool publish(const j706f::LabDisk& disk) {
    android::base::unique_fd fd(open(kStage, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600));
    if (!fd.ok()) return false;
    auto check = std::make_unique<j706f::LabDisk>();
    if (TEMP_FAILURE_RETRY(write(fd, disk.data(), disk.size())) == ssize_t(disk.size()) &&
        !fsync(fd) &&
        TEMP_FAILURE_RETRY(pread(fd, check->data(), check->size(), 0)) == ssize_t(check->size()) &&
        *check == disk && !rename(kStage, kModel)) return true;
    unlink(kStage);
    return false;
}

class BootControl final : public IBootControl {
  public:
    explicit BootControl(const j706f::Slots& slots, bool lab = false)
        : slots_(slots), lab_(lab) {}

    Return<uint32_t> getNumberSlots() override { return 2; }
    Return<uint32_t> getCurrentSlot() override {
        std::lock_guard<std::mutex> lock(mutex_);
        return slots_.current;
    }
    Return<uint32_t> getActiveBootSlot() override {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!refresh()) return UINT32_MAX;
        return slots_.active;
    }

    Return<void> getSuffix(uint32_t slot, getSuffix_cb cb) override {
        cb(slot < 2 ? j706f::kSuffix[slot] : "");
        return Void();
    }
    Return<BoolResult> isSlotBootable(uint32_t slot) override {
        std::lock_guard<std::mutex> lock(mutex_);
        if (slot >= 2 || !refresh()) return BoolResult::INVALID_SLOT;
        return (slots_.flags[slot] & j706f::kUnbootable) ? BoolResult::FALSE : BoolResult::TRUE;
    }
    Return<BoolResult> isSlotMarkedSuccessful(uint32_t slot) override {
        std::lock_guard<std::mutex> lock(mutex_);
        if (slot >= 2 || !refresh()) return BoolResult::INVALID_SLOT;
        return (slots_.flags[slot] & j706f::kSuccessful) ? BoolResult::TRUE : BoolResult::FALSE;
    }

    // This recovery only inspects conventional A/B slots.
    Return<MergeStatus> getSnapshotMergeStatus() override { return MergeStatus::NONE; }
    Return<bool> setSnapshotMergeStatus(MergeStatus) override { return false; }
    Return<void> markBootSuccessful(markBootSuccessful_cb cb) override { return deny(cb); }
    Return<void> setActiveBootSlot(uint32_t target, setActiveBootSlot_cb cb) override {
        if (!lab_) {
            CommandResult result{};
            {
                std::lock_guard<std::mutex> lock(mutex_);
                std::string err;
                j706f::RealSlotControl disk;
                result.success = disk.load(target, &err) &&
                    disk.activateManual(&err);
                if (result.success)
                    ALOGI("J706F: switched active slot to %s", j706f::kSuffix[target]);
                if (!result.success)
                    result.errMsg = err.empty() ? "J706F slot switch rejected" : err;
            }
            cb(result);
            return Void();
        }
        CommandResult result{};
        {
            std::lock_guard<std::mutex> lock(mutex_);
            auto disk = std::make_unique<j706f::LabDisk>();
            j706f::Slots next{};
            result.success = laboratory() && readModel(*disk) &&
                j706f::selectSlot(*disk, j706f::kSuffix[slots_.current], target, next) &&
                populated(target) && publish(*disk);
            if (result.success) {
                slots_ = next;
            }
            else result.errMsg = "J706F lab slot transaction rejected";
        }
        cb(result);
        return Void();
    }
    Return<void> setSlotAsUnbootable(uint32_t target, setSlotAsUnbootable_cb cb) override {
        if (lab_) return deny(cb);
        CommandResult result{};
        {
            std::lock_guard<std::mutex> lock(mutex_);
            j706f::RealSlotControl disk;
            std::string err;
            result.success = disk.load(target, &err) && disk.mark(&err);
            if (!result.success)
                result.errMsg = err.empty() ? "J706F: OTA mark rejected" : err;
        }
        cb(result);
        return Void();
    }

  private:
    // The recovery parent commits verified installations outside this service.
    bool refresh() {
        return lab_ || j706f::readRealSlots(slots_.current, slots_);
    }

    j706f::Slots slots_;
    const bool lab_;
    std::mutex mutex_;
    template <typename Callback>
    static Return<void> deny(const Callback& cb) {
        CommandResult result{};
        result.success = false;
        result.errMsg = "J706F recovery boot control is read-only";
        cb(result);
        return Void();
    }
};

// Construct the guarded implementation in the recovery executable. Passthrough
// discovery can select the stock QTI implementation while FBE has /vendor mounted.
android::sp<IBootControl> createBootControl() {
    char suffix[PROP_VALUE_MAX] = {};
    if (!__system_property_get("ro.boot.slot_suffix", suffix)) return nullptr;
    if (laboratory()) {
        auto disk = std::make_unique<j706f::LabDisk>();
        j706f::Slots initial{};
        if (!readModel(*disk) || !j706f::inspect(*disk, suffix, initial)) return nullptr;
        return android::sp<BootControl>::make(initial, true);
    }
    int fd = open("/dev/block/sde", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        ALOGE("Cannot open boot LUN: %s", strerror(errno));
        return nullptr;
    }
    j706f::GptDiskImage image;
    std::string err;
    const bool read = j706f::readGptPair(fd, image, &err);
    close(fd);
    j706f::Slots slots{};
    if (!read || !j706f::inspectBootSlots(image, suffix, slots, &err)) {
        ALOGE("Invalid boot slot suffix or ROW boot GPT: %s", err.c_str());
        return nullptr;
    }
    ALOGI("Controlled HAL: current=%s active=%s", suffix, j706f::kSuffix[slots.active]);
    return android::sp<BootControl>::make(slots);
}
}  // namespace

int main() {
    android::hardware::configureRpcThreadpool(1, true);
    auto service = createBootControl();
    if (!service) return 1;
    // Let hwservicemanager track clients, including fastbootd and the OTA
    // installer. Relocking /data must never kill an in-flight slot operation.
    auto& registrar = android::hardware::LazyServiceRegistrar::getInstance();
    if (registrar.registerService(service, "default") != android::OK) {
        ALOGE("J706F: failed to register recovery Boot HAL");
        return 1;
    }
    android::hardware::joinRpcThreadpool();
    return 1;
}
