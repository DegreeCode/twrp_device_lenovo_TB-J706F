#pragma once

#include "OtaProfiles.h"
#include <android-base/unique_fd.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <openssl/evp.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace j706f {

// S630601 ROW_SVC. Pin the exact signed vbmeta pair verified offline
// with avbtool --follow_chain_partitions against dtbo and kRowTargets.
// Never derive these trust anchors from the incoming ZIP or its properties.
inline constexpr ImagePin kRowRetained[] = {
    {"dtbo", 8388608, "18ae19a59852665e6d26c39cb32a5a55860fc6370ac63c244a818d2373975942"},
    {"vbmeta", 8192, "18ca8089a197329538e489ce2fc7eee93ceb057be2dc0eec424fb78f4977d1f8"},
    {"vbmeta_system", 4096, "ca9cc4eb3f14f969b8df20a79c6e82a7bccce8e5e2941c75fa728ad7b4c10843"},
};

inline constexpr ImagePin kRowFirmware[] = {
    {"xbl", 3216600, "52dc752b6bb9712793dd99f9db930f559485d392526205d3a9acf8c304b1f569"},
    {"xbl_config", 88876, "f8e99fc1d33c73f37b6ba5248eb6385e2fdce3cf161eec60b271068ded24f83a"},
    {"abl", 151552, "4943b6275a1c22326de1127ceb8a1ac65676cccd2544dec4dc91e07a70fe3263"},
    {"tz", 2064384, "2f0cb634f02d68cd88532b567bb7b9eba0b91b4384d1bcf96ef6801d2745d881"},
    {"keymaster", 242223, "4ecc8c9b6ee37ba95f5ec2f8ae708a7a26876ad8d46d458eb5cd6104f89d35a0"},
    {"hyp", 393392, "31ef70db4cac5fe261748fba495c9e04442dd5a937e2ed56d6abaaa052259842"},
    {"cmnlib", 398870, "00c695cc7a09c02097168e1350a45af7c035320e84a71a0c9b8da1964f5978df"},
    {"cmnlib64", 520150, "58db31bb4f63f1f0baf8deef32f30c87dc7796c58f3b1e24d5594ef1ee65a555"},
};

inline std::string otaReadDigest(int fd, uint64_t size) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return {};
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1;
    std::vector<unsigned char> buf(65536);
    for (uint64_t pos = 0; ok && pos < size;) {
        const size_t count = size - pos < buf.size() ? size - pos : buf.size();
        const auto n = TEMP_FAILURE_RETRY(pread(fd, buf.data(), count, pos));
        if (n <= 0) {
            ok = false;
            break;
        }
        ok = EVP_DigestUpdate(ctx, buf.data(), n) == 1;
        pos += n;
    }
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned length = 0;
    ok = ok && EVP_DigestFinal_ex(ctx, hash, &length) == 1 && length == 32;
    EVP_MD_CTX_free(ctx);
    return ok ? otaHex(std::string(reinterpret_cast<char*>(hash), length)) : "";
}

struct RetainedImage {
    uint64_t device;  // Bionic st_rdev can be wider than dev_t on 32-bit ARM.
    uint64_t bytes;
    std::string hash;
    bool operator==(const RetainedImage& other) const {
        return device == other.device && bytes == other.bytes && hash == other.hash;
    }
};

inline bool checkStockImage(const ImagePin& pin, uint32_t slot, RetainedImage* out) {
    if (slot > 1) return false;
    const std::string path = std::string("/dev/block/by-name/") + pin.name +
                             (slot ? "_b" : "_a");
    android::base::unique_fd fd(open(path.c_str(), O_RDONLY | O_CLOEXEC));
    struct stat st{};
    uint64_t capacity = 0;
    int ro = 0;
    if (!fd.ok() || fstat(fd.get(), &st) || !S_ISBLK(st.st_mode) ||
        ioctl(fd.get(), BLKGETSIZE64, &capacity) || capacity < pin.bytes) return false;
    if (out) {
        const uint64_t expected = std::string(pin.name) == "dtbo" ? 25165824 : 65536;
        if (capacity != expected || ioctl(fd.get(), BLKROGET, &ro) || ro != 1) return false;
    }
    // The signed reference files are shorter than their physical partitions.
    if (otaReadDigest(fd.get(), pin.bytes) != pin.sha256) return false;
    if (out) {
        *out = {st.st_rdev, capacity, otaReadDigest(fd.get(), capacity)};
        if (out->hash.empty() || ioctl(fd.get(), BLKROGET, &ro) || ro != 1) return false;
    }
    return true;
}

inline bool snapshotStockOta(uint32_t target, std::vector<RetainedImage>& out) {
    for (const auto& firmware : kRowFirmware) {
        if (!checkStockImage(firmware, target, nullptr) ||
            !checkStockImage(firmware, 1 - target, nullptr)) return false;
    }
    out.clear();
    for (const auto& pin : kRowRetained) {
        RetainedImage image{};
        if (!checkStockImage(pin, target, &image)) return false;
        for (const auto& previous : out)
            if (previous.device == image.device) return false;
        out.push_back(std::move(image));
    }
    return out.size() == 3;
}

}  // namespace j706f
