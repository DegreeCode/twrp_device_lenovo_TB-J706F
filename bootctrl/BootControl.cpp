#define LOG_TAG "J706F-BootControl"
#include "LabGpt.h"
#include <errno.h>
#include "RecoveryPolicy.h"
#include "UfsSlotControl.h"

#include <android-base/unique_fd.h>
#include <liblp/liblp.h>
#include <linux/magic.h>
#include <memory>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <sys/vfs.h>

#include <android/hardware/boot/1.2/IBootControl.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <log/log.h>
#include <sys/ioctl.h>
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
    const std::string suffix = j706f::kSuffix[target];
    for (const auto* part : {"boot", "recovery"}) {
        const auto path = std::string("/dev/block/by-name/") + part + suffix;
        android::base::unique_fd fd(open(path.c_str(), O_RDONLY | O_CLOEXEC));
        uint8_t header[48];
        uint64_t capacity = 0;
        if (!fd.ok() || TEMP_FAILURE_RETRY(read(fd, header, sizeof(header))) != ssize_t(sizeof(header)) ||
            memcmp(header, "ANDROID!", 8) || ioctl(fd, BLKGETSIZE64, &capacity) ||
            j706f::load<uint32_t>(header + 36) != 4096 ||
            j706f::load<uint32_t>(header + 40) != 2) return false;
        const uint64_t kernel = j706f::load<uint32_t>(header + 8);
        const uint64_t ramdisk = j706f::load<uint32_t>(header + 16);
        if (!kernel || !ramdisk || 4096 + ((kernel + 4095) & ~4095ULL) + ramdisk > capacity)
            return false;
    }
    auto metadata = android::fs_mgr::ReadMetadata("/dev/block/by-name/super", target);
    if (!metadata) return false;
    for (const auto* name : {"system", "system_ext", "product", "vendor"}) {
        bool found = false;
        for (const auto& part : metadata->partitions) {
            if (android::fs_mgr::GetPartitionName(part) != name + suffix) continue;
            if (found || !part.num_extents || part.first_extent_index >= metadata->extents.size() ||
                part.num_extents > metadata->extents.size() - part.first_extent_index) return false;
            for (uint32_t i = 0; i < part.num_extents; ++i) {
                const auto& extent = metadata->extents[part.first_extent_index + i];
                if (extent.target_type != LP_TARGET_TYPE_LINEAR || !extent.num_sectors) return false;
            }
            found = true;
        }
        if (!found) return false;
    }
    return true;
}

bool xblPopulated(uint32_t target) {
    if (target >= 2) return false;
    const std::string suffix = j706f::kSuffix[target];
    for (const auto* part : {"xbl", "xbl_config"}) {
        const std::string path = std::string("/dev/block/by-name/") + part + suffix;
        android::base::unique_fd fd(open(path.c_str(), O_RDONLY | O_CLOEXEC));
        uint64_t capacity = 0;
        uint8_t header[4096];
        if (!fd.ok() || ioctl(fd, BLKGETSIZE64, &capacity) != 0 ||
            capacity < sizeof(header) ||
            TEMP_FAILURE_RETRY(read(fd, header, sizeof(header))) !=
                ssize_t(sizeof(header)))
            return false;
        bool nonzero = false;
        for (uint8_t byte : header) {
            if (byte != 0) {
                nonzero = true;
                break;
            }
        }
        if (!nonzero) return false;
    }
    return true;
}

bool readGptDevice(const char* path, j706f::GptDiskImage& image, std::string* err) {
    android::base::unique_fd fd(open(path, O_RDONLY | O_CLOEXEC));
    if (!fd.ok()) {
        if (err) *err = std::string("J706F: cannot open ") + path;
        return false;
    }
    return j706f::readGptPair(fd.get(), image, err);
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
        : slots_(slots), lab_(lab), active_(slots.active) {}

    Return<uint32_t> getNumberSlots() override { return 2; }
    Return<uint32_t> getCurrentSlot() override {
        std::lock_guard<std::mutex> lock(mutex_);
        return slots_.current;
    }
    Return<uint32_t> getActiveBootSlot() override {
        std::lock_guard<std::mutex> lock(mutex_);
        return active_;
    }

    Return<void> getSuffix(uint32_t slot, getSuffix_cb cb) override {
        cb(slot < 2 ? j706f::kSuffix[slot] : "");
        return Void();
    }
    Return<BoolResult> isSlotBootable(uint32_t slot) override {
        std::lock_guard<std::mutex> lock(mutex_);
        if (slot >= 2) return BoolResult::INVALID_SLOT;
        return (slots_.flags[slot] & j706f::kUnbootable) ? BoolResult::FALSE : BoolResult::TRUE;
    }
    Return<BoolResult> isSlotMarkedSuccessful(uint32_t slot) override {
        std::lock_guard<std::mutex> lock(mutex_);
        if (slot >= 2) return BoolResult::INVALID_SLOT;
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
                result.success = switchRealSlot(target, &err);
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
                active_ = next.active;
            }
            else result.errMsg = "J706F lab slot transaction rejected";
        }
        cb(result);
        return Void();
    }
    Return<void> setSlotAsUnbootable(uint32_t, setSlotAsUnbootable_cb cb) override { return deny(cb); }

  private:
    bool switchRealSlot(uint32_t target, std::string* err) {
        if (target >= 2) {
            *err = "J706F: invalid target slot";
            return false;
        }
        if (j706f::property("ro.product.vendor.device") != "J706F") {
            *err = "J706F: unexpected vendor device";
            return false;
        }
        j706f::GptDiskImage sde_orig;
        j706f::GptDiskImage sda_orig;
        if (!readGptDevice("/dev/block/sde", sde_orig, err) ||
            !readGptDevice("/dev/block/sda", sda_orig, err))
            return false;
        j706f::Slots diskSlots{};
        if (!j706f::inspectBootSlots(sde_orig, j706f::kSuffix[slots_.current], diskSlots, err) ||
            !j706f::validateGptPair(sda_orig, err))
            return false;

        if (target == active_) {
            j706f::GptDiskImage unchanged;
            const auto sdePlan =
                j706f::planSlotSwitch(sde_orig, target, true, unchanged, err);
            if (sdePlan != j706f::SwitchPlanStatus::kAlreadyActive) {
                if (sdePlan == j706f::SwitchPlanStatus::kReady || err->empty())
                    *err = "J706F: boot GPT slot is not already active";
                return false;
            }
            const auto sdaPlan =
                j706f::planSlotSwitch(sda_orig, target, false, unchanged, err);
            if (sdaPlan != j706f::SwitchPlanStatus::kAlreadyActive) {
                if (sdaPlan == j706f::SwitchPlanStatus::kReady || err->empty())
                    *err = "J706F: secondary GPT slot is not already active";
                return false;
            }
            if (!populated(target)) {
                ALOGE("J706F: target slot not populated");
                *err = "J706F: target slot not populated";
                return false;
            }
            return true;
        }

        if ((diskSlots.flags[target] & j706f::kUnbootable) != 0) {
            *err = "J706F: target slot is unbootable";
            return false;
        }
        if (!populated(target)) {
            ALOGE("J706F: target slot not populated");
            *err = "J706F: target slot not populated";
            return false;
        }
        if (!xblPopulated(target)) {
            *err = "J706F: target XBL slot not populated";
            return false;
        }

        j706f::GptDiskImage sde_next;
        j706f::GptDiskImage sda_next;
        const auto sdePlan =
            j706f::planSlotSwitch(sde_orig, target, true, sde_next, err);
        if (sdePlan != j706f::SwitchPlanStatus::kReady) {
            if (err->empty() || sdePlan == j706f::SwitchPlanStatus::kAlreadyActive)
                *err = "J706F: boot GPT switch is not ready";
            return false;
        }
        const auto sdaPlan =
            j706f::planSlotSwitch(sda_orig, target, false, sda_next, err);
        if (sdaPlan != j706f::SwitchPlanStatus::kReady) {
            if (err->empty() || sdaPlan == j706f::SwitchPlanStatus::kAlreadyActive)
                *err = "J706F: secondary GPT switch is not ready";
            return false;
        }
        j706f::Slots nextSlots{};
        if (!j706f::inspectBootSlots(sde_next, j706f::kSuffix[slots_.current],
                                     nextSlots, err))
            return false;
        if (nextSlots.active != target) {
            *err = "J706F: planned boot slot state is invalid";
            return false;
        }

        const char* xblPath = target == 0 ? "/dev/block/by-name/xbl_a"
                                          : "/dev/block/by-name/xbl_b";
        const std::string sgNode = j706f::findUfsScsiGenericNode(xblPath);
        if (sgNode.empty()) {
            *err = "J706F: target XBL UFS scsi generic node not found";
            return false;
        }

        android::base::unique_fd sdeFd(open("/dev/block/sde", O_RDWR | O_CLOEXEC));
        if (!sdeFd.ok()) {
            *err = "J706F: cannot open boot LUN for write";
            return false;
        }
        android::base::unique_fd sdaFd(open("/dev/block/sda", O_RDWR | O_CLOEXEC));
        if (!sdaFd.ok()) {
            *err = "J706F: cannot open secondary LUN for write";
            return false;
        }
        android::base::unique_fd sgFd(open(sgNode.c_str(), O_RDWR | O_CLOEXEC));
        if (!sgFd.ok()) {
            *err = "J706F: cannot open UFS boot LUN control node";
            return false;
        }
        uint8_t prevLun = 0;
        std::string preErr;
        if (!j706f::readUfsBootLun(sgFd.get(), prevLun, &preErr)) {
            *err = "J706F: cannot read UFS boot LUN";
            if (!preErr.empty()) *err += ": " + preErr;
            return false;
        }
        if (prevLun != j706f::kBootLunAId && prevLun != j706f::kBootLunBId) {
            *err = "J706F: unexpected UFS boot LUN";
            return false;
        }
        std::string commitErr;
        if (!j706f::commitGptPair(sdeFd.get(), sde_next, &commitErr)) {
            *err = "J706F: boot GPT commit failed";
            if (!commitErr.empty()) *err += ": " + commitErr;
            std::string rollbackErr;
            if (!j706f::commitGptPair(sdeFd.get(), sde_orig, &rollbackErr) &&
                !rollbackErr.empty()) {
                *err += "; sde rollback failed: " + rollbackErr;
            }
            return false;
        }
        commitErr.clear();
        if (!j706f::commitGptPair(sdaFd.get(), sda_next, &commitErr)) {
            *err = "J706F: secondary GPT commit failed";
            if (!commitErr.empty()) *err += ": " + commitErr;
            std::string rollbackErr;
            if (!j706f::commitGptPair(sdaFd.get(), sda_orig, &rollbackErr) &&
                !rollbackErr.empty()) {
                *err += "; sda rollback failed: " + rollbackErr;
            }
            std::string sdeRollbackErr;
            if (!j706f::commitGptPair(sdeFd.get(), sde_orig, &sdeRollbackErr) &&
                !sdeRollbackErr.empty()) {
                *err += "; sde rollback failed: " + sdeRollbackErr;
            }
            return false;
        }
        commitErr.clear();
        const uint8_t lun = target == 0 ? j706f::kBootLunAId : j706f::kBootLunBId;
        if (!j706f::writeUfsBootLun(sgFd.get(), lun, &commitErr)) {
            *err = "J706F: UFS boot LUN commit failed";
            if (!commitErr.empty()) *err += ": " + commitErr;
            if (prevLun == j706f::kBootLunAId || prevLun == j706f::kBootLunBId) {
                std::string lunErr;
                if (!j706f::writeUfsBootLun(sgFd.get(), prevLun, &lunErr) &&
                    !lunErr.empty()) {
                    *err += "; UFS boot LUN rollback failed: " + lunErr;
                }
            }
            std::string rollbackErr;
            if (!j706f::commitGptPair(sdaFd.get(), sda_orig, &rollbackErr) &&
                !rollbackErr.empty()) {
                *err += "; sda rollback failed: " + rollbackErr;
            }
            std::string sdeRollbackErr;
            if (!j706f::commitGptPair(sdeFd.get(), sde_orig, &sdeRollbackErr) &&
                !sdeRollbackErr.empty()) {
                *err += "; sde rollback failed: " + sdeRollbackErr;
            }
            return false;
        }
        slots_ = nextSlots;
        active_ = nextSlots.active;
        ALOGI("J706F: switched active slot to %s", j706f::kSuffix[target]);
        return true;
    }

    j706f::Slots slots_;
    const bool lab_;
    std::mutex mutex_;
    uint32_t active_;
    template <typename Callback>
    static Return<void> deny(const Callback& cb) {
        CommandResult result{};
        result.success = false;
        result.errMsg = "J706F recovery boot control is read-only";
        cb(result);
        return Void();
    }
};
}  // namespace

// The 1.2 service loads the 1.0 passthrough entry point and casts to 1.2.
extern "C" __attribute__((visibility("default")))
IBootControl* HIDL_FETCH_IBootControl(const char* name) {
    if (!name || std::strcmp(name, "default")) return nullptr;
    char suffix[PROP_VALUE_MAX] = {};
    if (!__system_property_get("ro.boot.slot_suffix", suffix)) return nullptr;
    if (laboratory()) {
        auto disk = std::make_unique<j706f::LabDisk>();
        j706f::Slots initial{};
        if (!readModel(*disk) || !j706f::inspect(*disk, suffix, initial)) return nullptr;
        return new BootControl(initial, true);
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
    return new BootControl(slots);
}
