#define LOG_TAG "J706F-BootControl"
#include "Slots.h"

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

class BootControl final : public IBootControl {
  public:
    explicit BootControl(const j706f::Slots& slots) : slots_(slots) {}

    Return<uint32_t> getNumberSlots() override { return 2; }
    Return<uint32_t> getCurrentSlot() override { return slots_.current; }
    Return<uint32_t> getActiveBootSlot() override { return slots_.active; }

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
    Return<void> setActiveBootSlot(uint32_t, setActiveBootSlot_cb cb) override { return deny(cb); }
    Return<void> setSlotAsUnbootable(uint32_t, setSlotAsUnbootable_cb cb) override { return deny(cb); }

  private:
    const j706f::Slots slots_;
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
