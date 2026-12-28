#pragma once

// Shared by TWRP and the recovery variant of libpayload_consumer.
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace j706f {

enum class OtaProfile { kInvalid, kFull, kStockDependent };

struct OtaTarget {
    std::string name;
    uint64_t size = 0;
    std::string hash;  // Raw SHA-256 from new_partition_info.
};

using OtaPlan = std::vector<OtaTarget>;

struct ImagePin {
    const char* name;
    uint64_t bytes;
    const char* sha256;
};

// S630601 ROW: the six images verified together against the signed pair in
// StockOta.h. Only extend this set as a unit after verifying the AVB chain.
inline constexpr ImagePin kRowTargets[] = {
    {"boot", 67108864, "26c3943638a48a40de88b7d24faf3dfd94accfacaf66b23858fe0cb7efcb2fda"},
    {"recovery", 100663296, "dd9f3d87a082d9ec3e7fa5a22c710001bd9e294b72ac45af08fc64874307ed89"},
    {"system", 1590009856, "4ef92dc854a7177f93683069778ca3deab5496da4a590c68821240ca1bce2184"},
    {"system_ext", 391004160, "10735f4ad7d3e5feebd320326c10a33b093b29135325d97dda935475a618eab2"},
    {"product", 2347757568, "8cfceaee7603260489487bb5195c6ed70bc0bcb11c1f23870e07b7f7175d9df1"},
    {"vendor", 691974144, "20ddb56fa02836bba1c276efa2d6463f73e3c05698f1df2ed4269d7a160b3478"},
};
inline constexpr const char* kRetainedNames[] = {"dtbo", "vbmeta", "vbmeta_system"};

inline unsigned otaPartitionBit(const std::string& name) {
    unsigned bit = 1;
    for (const auto& pin : kRowTargets) {
        if (name == pin.name) return bit;
        bit <<= 1;
    }
    for (const char* retained : kRetainedNames) {
        if (name == retained) return bit;
        bit <<= 1;
    }
    return 0;
}

inline OtaProfile classifyOtaPartitions(const std::vector<std::string>& names) {
    unsigned seen = 0;
    for (const auto& name : names) {
        const unsigned bit = otaPartitionBit(name);
        if (!bit || (seen & bit)) return OtaProfile::kInvalid;
        seen |= bit;
    }
    if (seen == (1u << 9) - 1) return OtaProfile::kFull;
    if (seen == (1u << 6) - 1) return OtaProfile::kStockDependent;
    return OtaProfile::kInvalid;
}

inline std::vector<std::string> otaNames(const OtaPlan& plan) {
    std::vector<std::string> names;
    for (const auto& target : plan) names.push_back(target.name);
    return names;
}

inline std::string otaHex(const std::string& bytes) {
    constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (unsigned char b : bytes) {
        out += digits[b >> 4];
        out += digits[b & 15];
    }
    return out;
}

inline OtaProfile verifiedOtaProfile(const OtaPlan& plan) {
    const auto profile = classifyOtaPartitions(otaNames(plan));
    for (const auto& part : plan) {
        if (!part.size || part.hash.size() != 32) return OtaProfile::kInvalid;
        if (profile == OtaProfile::kStockDependent) {
            bool matched = false;
            for (const auto& pin : kRowTargets) {
                if (part.name == pin.name && part.size == pin.bytes &&
                    otaHex(part.hash) == pin.sha256) matched = true;
            }
            if (!matched) return OtaProfile::kInvalid;
        }
    }
    return profile;
}

// Bind the verified parent plan and inactive slot to both engine checks.
// Only fixed allowlisted names, decimal sizes and hex digests cross exec.
inline std::string otaPlanToken(const OtaPlan& plan, uint32_t slot) {
    if (slot > 1 || verifiedOtaProfile(plan) == OtaProfile::kInvalid) return {};
    std::string token = std::to_string(slot);
    for (const auto& part : plan)
        token += ":" + part.name + ":" + std::to_string(part.size) + ":" + otaHex(part.hash);
    return token;
}

inline bool matchesOtaPlan(const OtaPlan& plan, uint32_t slot, const char* expected) {
    return expected && *expected && otaPlanToken(plan, slot) == expected;
}

}  // namespace j706f
