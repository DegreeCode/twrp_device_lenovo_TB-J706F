#pragma once

#include "RecoveryPolicy.h"
#include "SlotProbe.h"
#include "StockOta.h"
#include "UfsSlotControl.h"

#include <android-base/unique_fd.h>
#include <sys/file.h>

namespace j706f {

inline bool readSlotGpts(int sde, int sda, std::string_view suffix,
                         GptDiskImage& boot, GptDiskImage& secondary,
                         Slots& out, std::string* err = nullptr) {
    Slots slots{};
    if (!readGptPair(sde, boot, err) || !inspectBootSlots(boot, suffix, slots, err) ||
        !readGptPair(sda, secondary, err)) return false;
    GptDiskImage unchanged;
    if (planSlotSwitch(boot, slots.active, true, unchanged, err) != SwitchPlanStatus::kAlreadyActive ||
        planSlotSwitch(secondary, slots.active, false, unchanged, err) != SwitchPlanStatus::kAlreadyActive) {
        if (err) *err = "J706F: inconsistent active GPT slots";
        return false;
    }
    out = slots;
    return true;
}

inline bool readRealSlots(uint32_t current, Slots& out) {
    if (current >= 2) return false;
    android::base::unique_fd sde(open("/dev/block/sde", O_RDONLY | O_CLOEXEC));
    android::base::unique_fd sda(open("/dev/block/sda", O_RDONLY | O_CLOEXEC));
    GptDiskImage boot, secondary;
    return sde.ok() && sda.ok() &&
           readSlotGpts(sde.get(), sda.get(), kSuffix[current], boot, secondary, out);
}

// The recovery installer and the HAL service run in separate processes.
// Serialize each read/modify/write, including the final UFS readback.
class RealSlotControl {
  public:
    bool load(uint32_t target, std::string* err) {
        return load(target, err, -1);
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

    bool load(uint32_t target, std::string* err, int lockedSda) {
        const auto suffix = property("ro.boot.slot_suffix");
        if (target >= 2 || (suffix != "_a" && suffix != "_b") || lab() ||
            property("ro.product.vendor.device") != "J706F") {
            *err = "J706F: invalid device or slot";
            return false;
        }
        target_ = target;
        sde_.reset(open("/dev/block/sde", O_RDWR | O_CLOEXEC));
        // A duplicate shares the installer's flock. A separate open would
        // conflict with our own lock when mark() checks it before writing.
        sda_.reset(lockedSda < 0 ? open("/dev/block/sda", O_RDWR | O_CLOEXEC)
                                 : fcntl(lockedSda, F_DUPFD_CLOEXEC, 0));
        if (!sde_.ok() || !sda_.ok() || flock(sde_.get(), LOCK_EX | LOCK_NB)) {
            *err = "J706F: GPT unavailable or busy";
            return false;
        }
        if (!readSlotGpts(sde_.get(), sda_.get(), suffix, boot_, secondary_, slots_, err))
            return false;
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
    bool prepare(const OtaPlan& plan, std::string* err) {
        const auto profile = verifiedOtaProfile(plan);
        if (profile == OtaProfile::kInvalid || lock_.ok()) {
            *err = "J706F: unsupported OTA plan";
            return false;
        }
        const uint32_t target = property("ro.boot.slot_suffix") == "_a" ? 1 : 0;
        RealSlotControl disk;
        if (!disk.load(target, err) || !disk.lockForWrite(err)) return false;
        if (disk.slots_.active != disk.slots_.current ||
            !(disk.slots_.flags[disk.slots_.current] & kSuccessful)) {
            *err = "J706F: OTA source is not active and successful";
            return false;
        }
        retained_.clear();
        if (profile == OtaProfile::kStockDependent &&
            !snapshotStockOta(target, retained_)) {
            *err = "J706F: unverified S630601 firmware or retained AVB chain";
            return false;
        }
        token_ = otaPlanToken(plan, target);
        lock_.reset(disk.sda_.release());
        boot_ = std::move(disk.boot_);
        secondary_ = std::move(disk.secondary_);
        target_ = target;
        phase_ = Phase::kPrepared;
        return true;
    }

    bool markUnbootable(std::string* err) {
        if (phase_ != Phase::kPrepared) {
            *err = "J706F: OTA transaction not prepared";
            return false;
        }
        phase_ = Phase::kFinished;
        RealSlotControl disk;
        if (!loadUnchanged(disk, err) || !disk.mark(err)) return false;
        boot_ = std::move(disk.boot_);
        phase_ = Phase::kMarked;
        return true;
    }

    bool begin(const OtaPlan& plan, std::string* err) {
        return prepare(plan, err) && markUnbootable(err);
    }

    const std::string& token() const { return token_; }
    std::string targetSlot() const { return target_ < 2 ? (target_ == 0 ? "A" : "B") : ""; }

    bool retainedIntact() const {
        if (retained_.empty()) return true;
        std::vector<RetainedImage> now;
        return target_ < 2 && snapshotStockOta(target_, now) && now == retained_;
    }

    bool activateVerified(std::string* err) {
        if (phase_ != Phase::kMarked) {
            *err = "J706F: OTA transaction not marked";
            return false;
        }
        phase_ = Phase::kFinished;
        if (!retainedIntact()) {
            *err = "J706F: retained OTA partitions changed or unlocked";
            return false;
        }
        RealSlotControl disk;
        return loadUnchanged(disk, err) && disk.activate(SwitchMode::kVerifiedOta, err);
    }

  private:
    bool loadUnchanged(RealSlotControl& disk, std::string* err) const {
        if (!lock_.ok() || !disk.load(target_, err, lock_.get())) return false;
        if (!sameGpt(boot_, disk.boot_) || !sameGpt(secondary_, disk.secondary_)) {
            *err = "J706F: GPT changed during OTA";
            return false;
        }
        return true;
    }

    std::string token_;
    std::vector<RetainedImage> retained_;
    android::base::unique_fd lock_;
    GptDiskImage boot_, secondary_;
    enum class Phase { kInitial, kPrepared, kMarked, kFinished };
    Phase phase_ = Phase::kInitial;
    uint32_t target_ = 2;
};

}  // namespace j706f
