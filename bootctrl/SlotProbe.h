#pragma once

#include "Slots.h"

#include <android-base/unique_fd.h>
#include <fcntl.h>
#include <liblp/liblp.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>
#include <string>

namespace j706f {

inline bool validSlotBootHeaders(uint32_t target) {
    if (target >= 2) return false;
    const std::string suffix = kSuffix[target];
    for (const auto* part : {"boot", "recovery"}) {
        const std::string path = std::string("/dev/block/by-name/") + part + suffix;
        android::base::unique_fd fd(open(path.c_str(), O_RDONLY | O_CLOEXEC));
        uint8_t header[48];
        uint64_t capacity = 0;
        if (!fd.ok() ||
            TEMP_FAILURE_RETRY(read(fd, header, sizeof(header))) !=
                ssize_t(sizeof(header)) ||
            std::memcmp(header, "ANDROID!", 8) != 0 ||
            ioctl(fd, BLKGETSIZE64, &capacity) != 0 ||
            load<uint32_t>(header + 36) != 4096 ||
            load<uint32_t>(header + 40) != 2)
            return false;
        const uint64_t kernel = load<uint32_t>(header + 8);
        const uint64_t ramdisk = load<uint32_t>(header + 16);
        if (!kernel || !ramdisk ||
            4096 + ((kernel + 4095) & ~4095ULL) + ramdisk > capacity)
            return false;
    }
    return true;
}

inline bool superSlotPopulated(uint32_t target) {
    if (target >= 2) return false;
    auto metadata = android::fs_mgr::ReadMetadata("/dev/block/by-name/super", target);
    if (!metadata) return false;
    const std::string suffix = kSuffix[target];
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

inline bool xblSlotPopulated(uint32_t target) {
    if (target >= 2) return false;
    const std::string suffix = kSuffix[target];
    for (const auto* part : {"xbl", "xbl_config"}) {
        const std::string path = std::string("/dev/block/by-name/") + part + suffix;
        android::base::unique_fd fd(open(path.c_str(), O_RDONLY | O_CLOEXEC));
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

inline bool slotPopulated(uint32_t target) {
    return validSlotBootHeaders(target) && superSlotPopulated(target) &&
           xblSlotPopulated(target);
}

}  // namespace j706f
