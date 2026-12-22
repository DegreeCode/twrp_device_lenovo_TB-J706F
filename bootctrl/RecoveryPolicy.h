#pragma once

#include <fcntl.h>
#include <openssl/sha.h>
#include <linux/magic.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/vfs.h>
#include <unistd.h>

#include <cstring>
#include <string>

namespace j706f {

inline std::string property(const char* name) {
    char value[PROP_VALUE_MAX]{};
    __system_property_get(name, value);
    return value;
}

// The only permitted destination is a pre-existing RAM file in the diskless
// guest. No block path from a caller or backup is ever opened for writing.
constexpr char kTarget[] = "/tmp/j706f-lab/boot.img";
constexpr off_t kBootBytes = 4 * 1024 * 1024;

inline bool lab() {
    return property("ro.boot.serialno") == "lab" && property("ro.boot.j706f_lab") == "1";
}

inline int openBootTarget(const std::string& mount, const std::string& device) {
    const auto slot = property("ro.boot.slot_suffix");
    if (!lab() || (slot != "_a" && slot != "_b") || mount != "/boot" ||
        device != "/dev/block/by-name/boot" + slot) return -1;

    struct stat before{}, after{};
    struct statfs fs{};
    if (lstat(kTarget, &before) || !S_ISREG(before.st_mode) || before.st_uid != 0 ||
        before.st_nlink != 1 || before.st_size != kBootBytes ||
        statfs(kTarget, &fs) || fs.f_type != TMPFS_MAGIC) return -1;

    int fd = open(kTarget, O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;
    if (fstat(fd, &after) || after.st_dev != before.st_dev || after.st_ino != before.st_ino ||
        after.st_size != kBootBytes || after.st_nlink != 1) {
        close(fd);
        return -1;
    }
    return fd;
}


// Associate local raw backups with the recovery device profile, physical
// slot, partition, byte count and content. This is not a signature.
inline std::string bootRecord(int fd) {
    const auto slot = property("ro.boot.slot_suffix");
    struct stat st{};
    if ((slot != "_a" && slot != "_b") || property("ro.product.vendor.device") != "J706F" ||
        fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0) return {};
    SHA256_CTX hash;
    SHA256_Init(&hash);
    unsigned char buf[16384];
    for (off_t at = 0; at < st.st_size; ) {
        const auto count = TEMP_FAILURE_RETRY(pread(fd, buf, sizeof(buf), at));
        if (count <= 0 || count > st.st_size - at) return {};
        SHA256_Update(&hash, buf, count);
        at += count;
    }
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256_Final(digest, &hash);
    std::string record = "J706F-raw-v1\ndevice=J706F\npartition=boot" + slot +
        "\nbytes=" + std::to_string(st.st_size) + "\nsha256=";
    constexpr char hex[] = "0123456789abcdef";
    for (auto b : digest) {
        record += hex[b >> 4];
        record += hex[b & 15];
    }
    return record + "\n";
}

inline bool bindBoot(const std::string& folder, const std::string& image,
                     const std::string& device) {
    if (device != "/dev/block/by-name/boot" + property("ro.boot.slot_suffix")) return false;
    int fd = open(image.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    const auto record = bootRecord(fd);
    close(fd);
    if (record.empty()) return false;
    fd = open((folder + "/.j706f-boot").c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    bool ok = TEMP_FAILURE_RETRY(write(fd, record.data(), record.size())) == ssize_t(record.size()) &&
              fsync(fd) == 0;
    return close(fd) == 0 && ok;
}

inline bool matchesBoot(const std::string& folder, int source) {
    const auto expected = bootRecord(source);
    if (expected.empty()) return false;
    int fd = open((folder + "/.j706f-boot").c_str(),
                  O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat st{};
    char data[256];
    bool ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size == off_t(expected.size()) &&
        TEMP_FAILURE_RETRY(read(fd, data, sizeof(data))) == ssize_t(expected.size()) &&
        !memcmp(data, expected.data(), expected.size());
    close(fd);
    return ok;
}
}  // namespace j706f
