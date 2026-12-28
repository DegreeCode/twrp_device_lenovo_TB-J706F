#pragma once

#include "RecoveryPolicy.h"
#include "SlotProbe.h"
#include "StockOta.h"
#include "UfsSlotControl.h"

#include <android-base/unique_fd.h>
#include <sys/file.h>

namespace j706f {

inline bool readRealSlots(uint32_t current, Slots& out) {
    android::base::unique_fd fd(open("/dev/block/sde", O_RDONLY | O_CLOEXEC));
    GptDiskImage disk;
    return current < 2 && fd.ok() && readGptPair(fd.get(), disk) &&
           inspectBootSlots(disk, kSuffix[current], out);
}

// The recovery installer and the HAL service run in separate processes.
// Serialize each read/modify/write, including the final UFS readback.
class RealSlotControl {
  public:
    bool load(uint32_t target, std::string* err) {
        const auto suffix = property("ro.boot.slot_suffix");
        if (target >= 2 || (suffix != "_a" && suffix != "_b") || lab() ||
            property("ro.product.vendor.device") != "J706F") {
            *err = "J706F: invalid device or slot";
            return false;
        }
        target_ = target;
        sde_.reset(open("/dev/block/sde", O_RDWR | O_CLOEXEC));
        sda_.reset(open("/dev/block/sda", O_RDWR | O_CLOEXEC));
        if (!sde_.ok() || !sda_.ok() || flock(sde_.get(), LOCK_EX | LOCK_NB)) {
            *err = "J706F: GPT unavailable or busy";
            return false;
        }
        if (!readGptPair(sde_.get(), boot_, err) ||
            !inspectBootSlots(boot_, suffix, slots_, err) ||
            !readGptPair(sda_.get(), secondary_, err)) return false;
        GptDiskImage unchanged;
        if (planSlotSwitch(boot_, slots_.active, true, unchanged, err) !=
                SwitchPlanStatus::kAlreadyActive ||
            planSlotSwitch(secondary_, slots_.active, false, unchanged, err) !=
                SwitchPlanStatus::kAlreadyActive) {
            *err = "J706F: inconsistent active GPT slots";
            return false;
        }
        const auto node = findUfsScsiGenericNode(
            target == 0 ? "/dev/block/by-name/xbl_a" : "/dev/block/by-name/xbl_b");
        sg_.reset(open(node.c_str(), O_RDWR | O_CLOEXEC));
        if (!sg_.ok() || !readUfsBootLun(sg_.get(), lun_, err) ||
            lun_ != slots_.active + 1) {
            *err = "J706F: UFS boot LUN does not match active slot";
            return false;
        }
        return true;
    }

    bool mark(std::string* err) {
        GptDiskImage marked;
        if (!planOtaMark(boot_, secondary_, slots_.current, target_, lun_, marked, err))
            return false;
        // update_engine repeats the installer's mark. Do not rewrite the GPT.
        if (sameGpt(boot_, marked)) return true;
        if (!lockForWrite(err)) return false;
        if (!commitSlotSwitch(sde_.get(), sda_.get(), sg_.get(), boot_, secondary_,
                              marked, secondary_, lun_, lun_, err)) return false;
        boot_ = std::move(marked);
        return true;
    }

    bool activateManual(std::string* err) {
        return lockForWrite(err) && activate(SwitchMode::kManual, err);
    }

  private:
    friend class OtaSlotTransaction;

    bool activate(SwitchMode mode, std::string* err) {
        if (mode == SwitchMode::kVerifiedOta &&
            (slots_.active != slots_.current || target_ == slots_.current ||
             !(slots_.flags[slots_.current] & kSuccessful) ||
             slots_.flags[target_] != kUnbootable)) {
            *err = "J706F: OTA target was not marked";
            return false;
        }
        if (!slotPopulated(target_)) {
            *err = "J706F: target slot not populated";
            return false;
        }
        if (target_ == slots_.active) return true;
        GptDiskImage nextBoot, nextSecondary;
        if (planSlotSwitch(boot_, target_, true, nextBoot, err, mode) !=
                SwitchPlanStatus::kReady ||
            planSlotSwitch(secondary_, target_, false, nextSecondary, err) !=
                SwitchPlanStatus::kReady) return false;
        Slots next{};
        if (!inspectBootSlots(nextBoot, kSuffix[slots_.current], next, err) ||
            next.active != target_ || next.flags[target_] != kAbSlotActiveVal) {
            *err = "J706F: planned boot slot state is invalid";
            return false;
        }
        return commitSlotSwitch(sde_.get(), sda_.get(), sg_.get(), boot_, secondary_,
                                nextBoot, nextSecondary, lun_, target_ + 1, err);
    }

    // The installer holds this lock across the child and relock checks. The
    // child's idempotent HAL mark above only reads the already marked GPT.
    bool lockForWrite(std::string* err) {
        if (!flock(sda_.get(), LOCK_EX | LOCK_NB)) return true;
        *err = "J706F: OTA already running or lock unavailable";
        return false;
    }

    android::base::unique_fd sde_, sda_, sg_;
    GptDiskImage boot_, secondary_;
    Slots slots_{};
    uint32_t target_ = 2;
    uint8_t lun_ = 0;
};

// Only the parent installer retains this state. No persistent "verified"
// flag, property, or generic HAL operation can resurrect an interrupted slot.
class OtaSlotTransaction {
  public:
    bool begin(const OtaPlan& plan, std::string* err) {
        const auto profile = verifiedOtaProfile(plan);
        if (profile == OtaProfile::kInvalid || lock_.ok()) {
            *err = "J706F: unsupported OTA plan";
            return false;
        }
        const uint32_t target = property("ro.boot.slot_suffix") == "_a" ? 1 : 0;
        RealSlotControl disk;
        if (!disk.load(target, err) || !disk.lockForWrite(err)) return false;
        if (profile == OtaProfile::kStockDependent &&
            !snapshotStockOta(target, retained_)) {
            *err = "J706F: unverified S630601 firmware or retained AVB chain";
            return false;
        }
        if (!disk.mark(err)) return false;
        token_ = otaPlanToken(plan, target);
        lock_.reset(disk.sda_.release());
        marked_ = std::move(disk.boot_);
        secondary_ = std::move(disk.secondary_);
        target_ = target;
        return true;
    }

    const std::string& token() const { return token_; }

    bool retainedIntact() const {
        if (retained_.empty()) return true;
        std::vector<RetainedImage> now;
        return target_ < 2 && snapshotStockOta(target_, now) && now == retained_;
    }

    bool activateVerified(std::string* err) {
        if (!retainedIntact()) {
            target_ = 2;
            *err = "J706F: retained OTA partitions changed or unlocked";
            return false;
        }
        const uint32_t target = std::exchange(target_, 2);
        RealSlotControl disk;
        if (target >= 2 || !disk.load(target, err)) return false;
        if (!sameGpt(marked_, disk.boot_) || !sameGpt(secondary_, disk.secondary_)) {
            *err = "J706F: GPT changed during OTA";
            return false;
        }
        return disk.activate(SwitchMode::kVerifiedOta, err);
    }

  private:
    std::string token_;
    std::vector<RetainedImage> retained_;
    android::base::unique_fd lock_;
    GptDiskImage marked_, secondary_;
    uint32_t target_ = 2;
};

}  // namespace j706f
