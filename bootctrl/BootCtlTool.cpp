// Controlled Qualcomm SM7150 UFS A/B slot status and switch CLI for TB-J706F.
#include "UfsSlotControl.h"

#include <android-base/unique_fd.h>
#include <android/hardware/boot/1.2/IBootControl.h>
#include <fcntl.h>
#include <liblp/liblp.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <string>

namespace {

using android::base::unique_fd;
using android::hardware::boot::V1_0::BoolResult;
using android::hardware::boot::V1_0::CommandResult;
using android::hardware::boot::V1_2::IBootControl;

bool validPartitionHeaders(uint32_t target) {
    const std::string suffix = j706f::kSuffix[target];
    for (const auto* part : {"boot", "recovery"}) {
        const std::string path = std::string("/dev/block/by-name/") + part + suffix;
        unique_fd fd(open(path.c_str(), O_RDONLY | O_CLOEXEC));
        uint8_t header[48];
        uint64_t capacity = 0;
        if (!fd.ok() ||
            TEMP_FAILURE_RETRY(read(fd, header, sizeof(header))) !=
                ssize_t(sizeof(header)) ||
            std::memcmp(header, "ANDROID!", 8) != 0 ||
            ioctl(fd, BLKGETSIZE64, &capacity) != 0 ||
            j706f::load<uint32_t>(header + 36) != 4096 ||
            j706f::load<uint32_t>(header + 40) != 2)
            return false;
        const uint64_t kernel = j706f::load<uint32_t>(header + 8);
        const uint64_t ramdisk = j706f::load<uint32_t>(header + 16);
        if (!kernel || !ramdisk ||
            4096 + ((kernel + 4095) & ~4095ULL) + ramdisk > capacity)
            return false;
    }
    return true;
}

bool superPopulated(uint32_t target) {
    auto metadata = android::fs_mgr::ReadMetadata("/dev/block/by-name/super", target);
    if (!metadata) return false;
    const std::string suffix = j706f::kSuffix[target];
    for (const auto* name : {"system", "system_ext", "product", "vendor"}) {
        bool found = false;
        for (const auto& part : metadata->partitions) {
            if (android::fs_mgr::GetPartitionName(part) != name + suffix) continue;
            if (found || !part.num_extents ||
                part.first_extent_index >= metadata->extents.size() ||
                part.num_extents >
                    metadata->extents.size() - part.first_extent_index)
                return false;
            for (uint32_t i = 0; i < part.num_extents; ++i) {
                const auto& extent =
                    metadata->extents[part.first_extent_index + i];
                if (extent.target_type != LP_TARGET_TYPE_LINEAR ||
                    !extent.num_sectors)
                    return false;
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
        unique_fd fd(open(path.c_str(), O_RDONLY | O_CLOEXEC));
        uint64_t capacity = 0;
        uint8_t data[4096];
        if (!fd.ok() || ioctl(fd, BLKGETSIZE64, &capacity) != 0 ||
            capacity < sizeof(data) ||
            TEMP_FAILURE_RETRY(read(fd, data, sizeof(data))) != ssize_t(sizeof(data)))
            return false;
        bool nonzero = false;
        for (uint8_t byte : data) {
            if (byte != 0) {
                nonzero = true;
                break;
            }
        }
        if (!nonzero) return false;
    }
    return true;
}

bool populated(uint32_t target) {
    return target < 2 && validPartitionHeaders(target) && superPopulated(target) &&
           xblPopulated(target);
}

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
    for (int attempt = 0; attempt < 25; ++attempt) {
        auto boot = IBootControl::getService();
        if (boot) return boot;
        usleep(100000);
    }
    return nullptr;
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
    printf("gpt_sde=%s\n", gptValid("/dev/block/sde") ? "valid" : "invalid");
    printf("gpt_sda=%s\n", gptValid("/dev/block/sda") ? "valid" : "invalid");
    uint8_t lun = 0;
    if (readBootLun(lun)) {
        printf("bBootLunEn=%u\n", static_cast<unsigned>(lun));
    } else {
        printf("bBootLunEn=unknown\n");
    }
    printf("populated_a=%d\n", populated(0) ? 1 : 0);
    printf("populated_b=%d\n", populated(1) ? 1 : 0);
    return 0;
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
