// Controlled Qualcomm SM7150 UFS A/B slot status and switch CLI for TB-J706F.
#include "SlotProbe.h"
#include "UfsSlotControl.h"

#include <android-base/properties.h>
#include <android-base/unique_fd.h>
#include <android/hardware/boot/1.2/IBootControl.h>
#include <fcntl.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <string>

namespace {

using android::base::unique_fd;
using android::hardware::boot::V1_0::BoolResult;
using android::hardware::boot::V1_0::CommandResult;
using android::hardware::boot::V1_2::IBootControl;

bool gptValid(const char* path) {
    unique_fd fd(open(path, O_RDONLY | O_CLOEXEC));
    if (!fd.ok()) return false;
    j706f::GptDiskImage image;
    std::string err;
    return j706f::readGptPair(fd.get(), image, &err) &&
           j706f::validateGptPair(image, &err);
}

bool readBootLun(uint8_t& lun) {
    std::string sgNode;
    for (const auto* xbl : {"/dev/block/by-name/xbl_a", "/dev/block/by-name/xbl_b"}) {
        sgNode = j706f::findUfsScsiGenericNode(xbl);
        if (!sgNode.empty()) break;
    }
    if (sgNode.empty()) return false;
    unique_fd fd(open(sgNode.c_str(), O_RDWR | O_CLOEXEC));
    if (!fd.ok()) return false;
    std::string err;
    return j706f::readUfsBootLun(fd.get(), lun, &err);
}

android::sp<IBootControl> getBootControlService() {
    if (android::base::GetProperty("init.svc.hwservicemanager", "") != "running")
        return nullptr;
    // getService starts the lazy boot HAL and waits for its registration.
    return IBootControl::getService();
}

std::string boolResultText(android::hardware::Return<BoolResult> result) {
    if (!result.isOk()) return "unknown";
    switch (result.withDefault(BoolResult::INVALID_SLOT)) {
        case BoolResult::TRUE:
            return "1";
        case BoolResult::FALSE:
            return "0";
        default:
            return "invalid";
    }
}

int status() {
    auto boot = getBootControlService();
    std::string current = "unknown";
    std::string active = "unknown";
    std::string bootableA = "unknown";
    std::string bootableB = "unknown";
    std::string successfulA = "unknown";
    std::string successfulB = "unknown";
    if (boot) {
        const auto currentResult = boot->getCurrentSlot();
        if (currentResult.isOk()) current = std::to_string(currentResult);
        const auto activeResult = boot->getActiveBootSlot();
        if (activeResult.isOk()) active = std::to_string(activeResult);
        bootableA = boolResultText(boot->isSlotBootable(0));
        bootableB = boolResultText(boot->isSlotBootable(1));
        successfulA = boolResultText(boot->isSlotMarkedSuccessful(0));
        successfulB = boolResultText(boot->isSlotMarkedSuccessful(1));
    }

    printf("current_slot=%s\n", current.c_str());
    printf("active_slot=%s\n", active.c_str());
    printf("bootable_a=%s\n", bootableA.c_str());
    printf("bootable_b=%s\n", bootableB.c_str());
    printf("successful_a=%s\n", successfulA.c_str());
    printf("successful_b=%s\n", successfulB.c_str());
    const bool sdeValid = gptValid("/dev/block/sde");
    const bool sdaValid = gptValid("/dev/block/sda");
    printf("gpt_sde=%s\n", sdeValid ? "valid" : "invalid");
    printf("gpt_sda=%s\n", sdaValid ? "valid" : "invalid");
    uint8_t lun = 0;
    const bool lunValid = readBootLun(lun) &&
                          (lun == j706f::kBootLunAId || lun == j706f::kBootLunBId);
    if (lunValid) {
        printf("bBootLunEn=%u\n", static_cast<unsigned>(lun));
    } else {
        printf("bBootLunEn=unknown\n");
    }
    printf("populated_a=%d\n", j706f::slotPopulated(0) ? 1 : 0);
    printf("populated_b=%d\n", j706f::slotPopulated(1) ? 1 : 0);
    const auto validBit = [](const std::string& s) { return s == "0" || s == "1"; };
    if (!boot || !validBit(current) || !validBit(active)) return 1;
    if (android::base::GetProperty("ro.boot.j706f_lab", "") == "1" &&
        android::base::GetProperty("ro.boot.serialno", "") == "lab") return 0;
    if (!validBit(bootableA) || !validBit(bootableB) ||
        !validBit(successfulA) || !validBit(successfulB)) return 1;
    const uint8_t expectedLun = active == "0" ? j706f::kBootLunAId : j706f::kBootLunBId;
    return sdeValid && sdaValid && lunValid && lun == expectedLun ? 0 : 1;
}

int setActive(const char* arg) {
    std::string label;
    uint32_t target = 0;
    if (std::strcmp(arg, "A") == 0) {
        label = "A";
        target = 0;
    } else if (std::strcmp(arg, "B") == 0) {
        label = "B";
        target = 1;
    } else {
        fprintf(stderr, "j706f-bootctl: --set-active expects A or B\n");
        return 2;
    }
    auto boot = getBootControlService();
    if (!boot) {
        printf("set_active=%s success=0 err=HAL unavailable\n", label.c_str());
        return 1;
    }
    bool success = false;
    std::string err = "no callback result";
    const auto ret = boot->setActiveBootSlot(
        target, [&](const CommandResult& result) {
            success = result.success;
            err = result.errMsg.c_str();
        });
    if (!ret.isOk()) {
        success = false;
        err = "HIDL call failed";
    }
    printf("set_active=%s success=%d err=%s\n", label.c_str(), success ? 1 : 0,
           err.c_str());
    return success ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::strcmp(argv[1], "--status") == 0) return status();
    if (argc == 3 && std::strcmp(argv[1], "--set-active") == 0)
        return setActive(argv[2]);
    fprintf(stderr, "usage: j706f-bootctl --status | --set-active A|B\n");
    return 2;
}
