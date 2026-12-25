#pragma once
// Controlled A/B OTA payload policy and scoped inactive-slot/super unlock.
// Pure C++17 + POSIX, host-testable with mocked block/ioctl operations.

#include "RecoveryPolicy.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace j706f {

inline bool isAllowedOtaPartition(const std::string& name) {
    return name == "boot" || name == "recovery" || name == "dtbo" ||
           name == "vbmeta" || name == "vbmeta_system" || name == "system" ||
           name == "system_ext" || name == "vendor" || name == "product";
}

inline bool isLogicalOtaPartition(const std::string& name) {
    return name == "system" || name == "system_ext" || name == "product" ||
           name == "vendor";
}

inline std::string targetInactiveSlotSuffix(const std::string& activeSlot) {
    if (activeSlot == "_a") return "_b";
    if (activeSlot == "_b") return "_a";
    return "";
}

namespace ota_policy_detail {

inline bool readVarint(const uint8_t* data, size_t len, size_t& pos,
                       uint64_t& value) {
    value = 0;
    int shift = 0;
    for (int i = 0; i < 10; ++i) {
        if (pos >= len) return false;
        const uint8_t byte = data[pos++];
        if (i == 9 && (byte & 0xfe) != 0) return false;
        value |= static_cast<uint64_t>(byte & 0x7f) << shift;
        if ((byte & 0x80) == 0) return true;
        shift += 7;
    }
    return false;
}

inline bool skipField(const uint8_t* data, size_t len, size_t& pos,
                      uint64_t wire) {
    if (wire == 0) {
        uint64_t ignored = 0;
        return readVarint(data, len, pos, ignored);
    }
    if (wire == 1) {
        if (len - pos < 8) return false;
        pos += 8;
        return true;
    }
    if (wire == 2) {
        uint64_t length = 0;
        if (!readVarint(data, len, pos, length)) return false;
        if (length > static_cast<uint64_t>(len - pos)) return false;
        pos += static_cast<size_t>(length);
        return true;
    }
    if (wire == 5) {
        if (len - pos < 4) return false;
        pos += 4;
        return true;
    }
    return false;
}

inline bool validPartitionName(const std::string& name) {
    if (name.empty()) return false;
    for (char c : name) {
        const unsigned char ch = static_cast<unsigned char>(c);
        if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
              ch == '_')) {
            return false;
        }
    }
    return true;
}

inline bool parsePartitionUpdate(const uint8_t* data, size_t len,
                                 std::string& nameOut) {
    size_t pos = 0;
    bool foundName = false;
    std::string name;
    while (pos < len) {
        uint64_t tag = 0;
        if (!readVarint(data, len, pos, tag)) return false;
        const uint64_t field = tag >> 3;
        const uint64_t wire = tag & 7;
        if (field == 0 || field > 0x1fffffffULL) return false;
        if (wire == 3 || wire == 4 || wire == 6 || wire == 7) return false;
        if (field == 1) {
            if (wire != 2) return false;
            uint64_t nameLen = 0;
            if (!readVarint(data, len, pos, nameLen)) return false;
            if (nameLen == 0 ||
                nameLen > static_cast<uint64_t>(len - pos)) {
                return false;
            }
            const std::string candidate(
                reinterpret_cast<const char*>(data + pos),
                static_cast<size_t>(nameLen));
            if (!validPartitionName(candidate) || foundName) return false;
            name = candidate;
            foundName = true;
            pos += static_cast<size_t>(nameLen);
        } else {
            if (!skipField(data, len, pos, wire)) return false;
        }
    }
    if (!foundName) return false;
    nameOut = std::move(name);
    return true;
}

}  // namespace ota_policy_detail

inline bool parseCrAuManifestPartitions(const uint8_t* data, size_t len,
                                        std::vector<std::string>& outNames) {
    outNames.clear();
    if (!data || len == 0) return false;
    using namespace ota_policy_detail;
    std::vector<std::string> names;
    size_t pos = 0;
    while (pos < len) {
        uint64_t tag = 0;
        if (!readVarint(data, len, pos, tag)) {
            outNames.clear();
            return false;
        }
        const uint64_t field = tag >> 3;
        const uint64_t wire = tag & 7;
        if (field == 0 || field > 0x1fffffffULL ||
            wire == 3 || wire == 4 || wire == 6 || wire == 7) {
            outNames.clear();
            return false;
        }
        if (field == 13) {
            if (wire != 2) {
                outNames.clear();
                return false;
            }
            uint64_t partLen = 0;
            if (!readVarint(data, len, pos, partLen) || partLen == 0 ||
                partLen > static_cast<uint64_t>(len - pos)) {
                outNames.clear();
                return false;
            }
            std::string name;
            if (!parsePartitionUpdate(data + pos, static_cast<size_t>(partLen),
                                      name)) {
                outNames.clear();
                return false;
            }
            if (!isAllowedOtaPartition(name)) {
                outNames.clear();
                return false;
            }
            for (const std::string& existing : names) {
                if (existing == name) {
                    outNames.clear();
                    return false;
                }
            }
            names.push_back(std::move(name));
            pos += static_cast<size_t>(partLen);
        } else {
            if (!skipField(data, len, pos, wire)) {
                outNames.clear();
                return false;
            }
        }
    }
    if (names.empty()) return false;
    outNames = std::move(names);
    return true;
}

inline std::vector<std::string> otaUnlockDeviceList(
    const std::string& activeSlot,
    const std::vector<std::string>& partitions) {
    std::vector<std::string> devices;
    if (partitions.empty()) return devices;
    const std::string inactive = targetInactiveSlotSuffix(activeSlot);
    if (inactive.empty()) return devices;
    for (const std::string& name : partitions) {
        if (!isAllowedOtaPartition(name)) return {};
    }
    bool needsSuper = false;
    for (const std::string& name : partitions) {
        if (isLogicalOtaPartition(name)) {
            needsSuper = true;
            break;
        }
    }
    if (needsSuper) devices.push_back("/dev/block/by-name/super");
    for (const char* name :
         {"boot", "recovery", "dtbo", "vbmeta", "vbmeta_system"}) {
        bool present = false;
        for (const std::string& requested : partitions) {
            if (requested == name) {
                present = true;
                break;
            }
        }
        if (present) {
            devices.push_back(std::string("/dev/block/by-name/") + name +
                              inactive);
        }
    }
    return devices;
}

class ScopedOtaSlotUnlock {
public:
    ScopedOtaSlotUnlock() = default;
    ScopedOtaSlotUnlock(const ScopedOtaSlotUnlock&) = delete;
    ScopedOtaSlotUnlock& operator=(const ScopedOtaSlotUnlock&) = delete;
    ~ScopedOtaSlotUnlock() { (void)relock(); }

    bool unlock(const std::vector<std::string>& partitions) {
        if (!fds_.empty() || lab() ||
            property("ro.product.vendor.device") != "J706F") {
            return false;
        }
        const std::string active = property("ro.boot.slot_suffix");
        if (active != "_a" && active != "_b") return false;
        const std::string inactive = targetInactiveSlotSuffix(active);
        if (inactive.empty()) return false;
        const std::vector<std::string> devices =
            otaUnlockDeviceList(active, partitions);
        if (devices.empty()) return false;

        std::vector<dev_t> activeRdevs;
        for (const char* name :
             {"boot", "recovery", "dtbo", "vbmeta", "vbmeta_system"}) {
            const std::string path =
                std::string("/dev/block/by-name/") + name + active;
            const int activeFd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
            if (activeFd < 0) return false;
            struct stat activeStat {};
            const bool activeOk =
                fstat(activeFd, &activeStat) == 0 &&
                S_ISBLK(activeStat.st_mode);
            const bool activeClosed = close(activeFd) == 0;
            if (!activeOk || !activeClosed) return false;
            activeRdevs.push_back(activeStat.st_rdev);
        }

        std::vector<dev_t> seenRdevs;
        for (const std::string& device : devices) {
            const int fd = open(device.c_str(), O_RDONLY | O_CLOEXEC);
            if (fd < 0) {
                (void)relock();
                return false;
            }
            fds_.push_back(fd);
            struct stat st {};
            bool ok = fstat(fd, &st) == 0 && S_ISBLK(st.st_mode);
            if (ok) {
                if (isProtectedRdev(st.st_rdev)) ok = false;
                for (dev_t rdev : activeRdevs) {
                    if (rdev == st.st_rdev) ok = false;
                }
                for (dev_t rdev : seenRdevs) {
                    if (rdev == st.st_rdev) ok = false;
                }
            }
            if (ok) {
                int off = 0;
                ok = ioctl(fd, BLKROSET, &off) == 0;
                if (ok) {
                    int state = -1;
                    ok = ioctl(fd, BLKROGET, &state) == 0 && state == 0;
                }
            }
            if (!ok) {
                (void)relock();
                return false;
            }
            seenRdevs.push_back(st.st_rdev);
        }
        return true;
    }

    bool relock() {
        if (fds_.empty()) return false;
        bool ok = true;
        for (int fd : fds_) {
            int on = 1;
            const bool set = ioctl(fd, BLKROSET, &on) == 0;
            int state = -1;
            const bool verified =
                ioctl(fd, BLKROGET, &state) == 0 && state == 1;
            const bool closed = close(fd) == 0;
            if (!set || !verified || !closed) ok = false;
        }
        fds_.clear();
        return ok;
    }

private:
    std::vector<int> fds_;
};

}  // namespace j706f
