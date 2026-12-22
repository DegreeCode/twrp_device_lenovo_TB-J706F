#define LOG_TAG "J706F-BootControl"
#include "LabGpt.h"

#include <android-base/unique_fd.h>
#include <liblp/liblp.h>
#include <linux/magic.h>
#include <memory>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <sys/vfs.h>

#include <android/hardware/boot/1.2/IBootControl.h>
#include <errno.h>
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
    Return<uint32_t> getCurrentSlot() override { return slots_.current; }
    Return<uint32_t> getActiveBootSlot() override {
        std::lock_guard<std::mutex> lock(mutex_);
        return active_;
    }

    Return<void> getSuffix(uint32_t slot, getSuffix_cb cb) override {
        cb(slot < 2 ? j706f::kSuffix[slot] : "");
        return Void();
    }
    Return<BoolResult> isSlotBootable(uint32_t slot) override {
        if (slot >= 2) return BoolResult::INVALID_SLOT;
        return (slots_.flags[slot] & j706f::kUnbootable) ? BoolResult::FALSE : BoolResult::TRUE;
    }
    Return<BoolResult> isSlotMarkedSuccessful(uint32_t slot) override {
        if (slot >= 2) return BoolResult::INVALID_SLOT;
        return (slots_.flags[slot] & j706f::kSuccessful) ? BoolResult::TRUE : BoolResult::FALSE;
    }

    // This recovery only inspects conventional A/B slots.
    Return<MergeStatus> getSnapshotMergeStatus() override { return MergeStatus::NONE; }
    Return<bool> setSnapshotMergeStatus(MergeStatus) override { return false; }
    Return<void> markBootSuccessful(markBootSuccessful_cb cb) override { return deny(cb); }
    Return<void> setActiveBootSlot(uint32_t target, setActiveBootSlot_cb cb) override {
        if (!lab_) return deny(cb);
        CommandResult result{};
        {
            std::lock_guard<std::mutex> lock(mutex_);
            auto disk = std::make_unique<j706f::LabDisk>();
            j706f::Slots next{};
            result.success = laboratory() && readModel(*disk) &&
                j706f::selectSlot(*disk, j706f::kSuffix[slots_.current], target, next) &&
                populated(target) && publish(*disk);
            if (result.success) active_ = next.active;
            else result.errMsg = "J706F lab slot transaction rejected";
        }
        cb(result);
        return Void();
    }
    Return<void> setSlotAsUnbootable(uint32_t, setSlotAsUnbootable_cb cb) override { return deny(cb); }

  private:
    const j706f::Slots slots_;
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
    int sector = 0;
    j706f::Table table{};
    bool valid = ioctl(fd, BLKSSZGET, &sector) == 0 && sector == int(j706f::kSector) &&
        TEMP_FAILURE_RETRY(pread(fd, table.data(), table.size(), sector)) == ssize_t(table.size());
    close(fd);
    j706f::Slots slots{};
    if (!valid || !j706f::parse(table, suffix, slots)) {
        ALOGE("Invalid boot slot suffix or ROW boot GPT");
        return nullptr;
    }
    ALOGI("Read-only HAL: current=%s active=%s", suffix, j706f::kSuffix[slots.active]);
    return new BootControl(slots);
}
