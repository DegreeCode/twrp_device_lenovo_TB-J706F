#pragma once
// Controlled A/B OTA payload policy and scoped inactive-slot/super unlock.
// Pure C++17 + POSIX, host-testable with mocked block/ioctl operations.

#include "RecoveryPolicy.h"
#include "OtaProfiles.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace j706f {

inline bool isAllowedOtaPartition(const std::string& name) {
    return otaPartitionBit(name) != 0;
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

inline bool readBytes(const uint8_t* data, size_t len, size_t& pos, size_t& size) {
    uint64_t n = 0;
    if (!readVarint(data, len, pos, n) || !n || n > len - pos) return false;
    size = static_cast<size_t>(n);
    return true;
}

inline bool parseTargetInfo(const uint8_t* data, size_t len, OtaTarget& part) {
    size_t pos = 0;
    while (pos < len) {
        uint64_t tag = 0;
        if (!readVarint(data, len, pos, tag)) return false;
        if (tag == 8 && !part.size) {
            if (!readVarint(data, len, pos, part.size) || !part.size) return false;
        } else if (tag == 18 && part.hash.empty()) {
            size_t size = 0;
            if (!readBytes(data, len, pos, size) || size != 32) return false;
            part.hash.assign(reinterpret_cast<const char*>(data + pos), size);
            pos += size;
        } else {
            return false;
        }
    }
    return part.size && part.hash.size() == 32;
}

inline bool parsePartitionUpdate(const uint8_t* data, size_t len, OtaTarget& part) {
    size_t pos = 0;
    while (pos < len) {
        uint64_t tag = 0;
        if (!readVarint(data, len, pos, tag) || tag < 8 || tag > UINT32_MAX) return false;
        const uint64_t field = tag >> 3;
        const uint64_t wire = tag & 7;
        if (field == 1 || field == 7) {
            size_t size = 0;
            if (wire != 2 || !readBytes(data, len, pos, size)) return false;
            if (field == 1) {
                if (!part.name.empty() || size > 32) return false;
                part.name.assign(reinterpret_cast<const char*>(data + pos), size);
                if (!isAllowedOtaPartition(part.name)) return false;
            } else if (part.size || !parseTargetInfo(data + pos, size, part)) {
                return false;
            }
            pos += size;
        } else if (field == 6 || !skipField(data, len, pos, wire)) {
            // old_partition_info would make this a delta update.
            return false;
        }
    }
    return !part.name.empty() && part.size && part.hash.size() == 32;
}

}  // namespace ota_policy_detail

inline bool parseCrAuManifestPartitions(const uint8_t* data, size_t len, OtaPlan& out) {
    out.clear();
    if (!data || !len) return false;
    using namespace ota_policy_detail;
    OtaPlan plan;
    size_t pos = 0;
    while (pos < len) {
        uint64_t tag = 0;
        if (!readVarint(data, len, pos, tag) || tag < 8 || tag > UINT32_MAX) return false;
        const uint64_t field = tag >> 3;
        const uint64_t wire = tag & 7;
        if (field == 13) {
            size_t size = 0;
            if (plan.size() >= 9 || wire != 2 || !readBytes(data, len, pos, size))
                return false;
            OtaTarget target;
            if (!parsePartitionUpdate(data + pos, size, target)) return false;
            plan.push_back(std::move(target));
            pos += size;
        } else if (field == 12 || field == 16) {
            // Never let partial_update synthesize extra writes behind the allowlist.
            uint64_t value = 0;
            if (wire || !readVarint(data, len, pos, value) || value) return false;
        } else if (!skipField(data, len, pos, wire)) {
            return false;
        }
    }
    if (verifiedOtaProfile(plan) == OtaProfile::kInvalid) return false;
    out = std::move(plan);
    return true;
}

inline std::vector<std::string> otaUnlockDeviceList(
    const std::string& activeSlot,
    const std::vector<std::string>& partitions) {
    const auto profile = classifyOtaPartitions(partitions);
    const auto inactive = targetInactiveSlotSuffix(activeSlot);
    if (inactive.empty() || profile == OtaProfile::kInvalid) return {};
    std::vector<std::string> devices = {
        "/dev/block/by-name/super", "/dev/block/by-name/boot" + inactive,
        "/dev/block/by-name/recovery" + inactive};
    if (profile == OtaProfile::kFull) {
        for (const char* name : kRetainedNames)
            devices.push_back(std::string("/dev/block/by-name/") + name + inactive);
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

        // An alias to a retained device must never receive BLKROSET=0.
        if (classifyOtaPartitions(partitions) == OtaProfile::kStockDependent) {
            for (const char* name : kRetainedNames) {
                const auto path = std::string("/dev/block/by-name/") + name + inactive;
                struct stat st {};
                if (stat(path.c_str(), &st) || !S_ISBLK(st.st_mode)) return false;
                activeRdevs.push_back(st.st_rdev);
            }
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
