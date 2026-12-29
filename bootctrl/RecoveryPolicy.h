#pragma once

#include <cerrno>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <linux/fs.h>
#include <linux/magic.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/system_properties.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdint>
#include <cstdlib>
#include <vector>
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

inline bool privateMount(const std::string& path) {
    for (const char* mount : {"/data", "/metadata", "/persist", "/mnt/vendor/persist",
                              "/lenovocust", "/misc"}) {
        if (path == mount || path.find(std::string(mount) + "/") == 0) return true;
    }
    return false;
}

inline constexpr const char* kPermanentProtectedNames[] = {
    "persist", "ssd", "keystore", "frp", "fpinfo", "lenovocust", "lenovoraw",
    "cdt", "ddr", "devinfo", "dip", "spunvm", "limits", "uefivarstore",
    "secdata", "modemst1", "modemst2", "fsg", "fsc",
};
inline constexpr size_t kPermanentProtectedCount =
    sizeof(kPermanentProtectedNames) / sizeof(kPermanentProtectedNames[0]);

inline constexpr const char* kPrivateProtectedNames[] = {"userdata", "metadata", "misc"};
inline constexpr size_t kPrivateProtectedCount =
    sizeof(kPrivateProtectedNames) / sizeof(kPrivateProtectedNames[0]);

inline constexpr const char* kAll33ProtectedNames[] = {
    "boot_a", "boot_b", "recovery_a", "recovery_b", "dtbo_a", "dtbo_b",
    "vbmeta_a", "vbmeta_b", "vbmeta_system_a", "vbmeta_system_b", "super",
    "metadata", "userdata", "misc", "persist", "ssd", "keystore", "frp",
    "fpinfo", "lenovocust", "lenovoraw", "cdt", "ddr", "devinfo", "dip",
    "spunvm", "limits", "uefivarstore", "secdata", "modemst1", "modemst2",
    "fsg", "fsc",
};
inline constexpr size_t kAll33ProtectedCount =
    sizeof(kAll33ProtectedNames) / sizeof(kAll33ProtectedNames[0]);

namespace recovery_detail {

inline bool matchesRdev(dev_t rdev, const char* const* names, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        const std::string canonical = std::string("/dev/block/by-name/") + names[i];
        struct stat original{};
        if (stat(canonical.c_str(), &original) == 0 &&
            S_ISBLK(original.st_mode) && original.st_rdev == rdev) return true;
    }
    return false;
}

// Block aliases too, before mount helpers, fsck or formatting can run.
inline bool matchesBlock(const std::string& path, const char* const* names, size_t count) {
    if (path.empty()) return false;
    for (size_t i = 0; i < count; ++i) {
        if (path == names[i] || path == std::string("/dev/block/by-name/") + names[i])
            return true;
    }
    struct stat target{};
    return stat(path.c_str(), &target) == 0 && S_ISBLK(target.st_mode) &&
           matchesRdev(target.st_rdev, names, count);
}

}  // namespace recovery_detail

inline bool permanentProtectedBlock(const std::string& path) {
    return recovery_detail::matchesBlock(path, kPermanentProtectedNames, kPermanentProtectedCount);
}

inline bool privateBlock(const std::string& path) {
    return permanentProtectedBlock(path) ||
           recovery_detail::matchesBlock(path, kPrivateProtectedNames, kPrivateProtectedCount);
}

inline bool isProtectedRdev(dev_t rdev) {
    return recovery_detail::matchesRdev(rdev, kPermanentProtectedNames, kPermanentProtectedCount) ||
           recovery_detail::matchesRdev(rdev, kPrivateProtectedNames, kPrivateProtectedCount);
}

inline bool lab() {
    return property("ro.boot.serialno") == "lab" && property("ro.boot.j706f_lab") == "1";
}

inline bool isControlledWriteMount(const std::string& mount) {
    return mount == "/boot" || mount == "/recovery" || mount == "/dtbo";
}

inline bool controlledWriteTarget(const std::string& mount, const std::string& device) {
    if (property("ro.product.vendor.device") != "J706F") return false;
    const auto slot = property("ro.boot.slot_suffix");
    if (slot != "_a" && slot != "_b") return false;
    if (!isControlledWriteMount(mount)) return false;
    if (device != "/dev/block/by-name/" + mount.substr(1) + slot) return false;
    return !permanentProtectedBlock(device) && !privateBlock(device);
}

class ScopedBlockWriteUnlock {
public:
    ScopedBlockWriteUnlock() = default;
    ScopedBlockWriteUnlock(const ScopedBlockWriteUnlock&) = delete;
    ScopedBlockWriteUnlock& operator=(const ScopedBlockWriteUnlock&) = delete;
    ~ScopedBlockWriteUnlock() { (void)relock(); }

    bool unlock(const std::string& mount, const std::string& device) {
        if (lab() || fd_ >= 0 || !controlledWriteTarget(mount, device) ||
            permanentProtectedBlock(device) || privateBlock(device)) return false;
        int fd = open(device.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) return false;
        struct stat st{};
        if (fstat(fd, &st) != 0 || !S_ISBLK(st.st_mode) ||
            isProtectedRdev(st.st_rdev)) {
            close(fd);
            return false;
        }
        int off = 0;
        if (ioctl(fd, BLKROSET, &off) != 0) {
            close(fd);
            return false;
        }
        int state = -1;
        if (ioctl(fd, BLKROGET, &state) != 0 || state != 0) {
            int on = 1;
            (void)ioctl(fd, BLKROSET, &on);
            close(fd);
            return false;
        }
        fd_ = fd;
        rdev_ = st.st_rdev;
        return true;
    }

    dev_t rdev() const { return rdev_; }

    bool relock() {
        if (fd_ < 0) return false;
        int on = 1;
        const bool set = ioctl(fd_, BLKROSET, &on) == 0;
        int state = -1;
        const bool verified = ioctl(fd_, BLKROGET, &state) == 0 && state == 1;
        close(fd_);
        fd_ = -1;
        rdev_ = 0;
        return set && verified;
    }

private:
    int fd_ = -1;
    dev_t rdev_ = 0;
};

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


inline const char* rawMountName(const std::string& mount) {
    if (mount == "/boot") return "boot";
    if (mount == "/recovery") return "recovery";
    if (mount == "/dtbo") return "dtbo";
    return nullptr;
}

// Associate local raw backups with the recovery device profile, physical
// slot, partition, byte count and content. This is not a signature.
inline std::string rawRecord(const std::string& mount, int fd) {
    const auto slot = property("ro.boot.slot_suffix");
    const char* name = rawMountName(mount);
    if (!name || (slot != "_a" && slot != "_b") ||
        property("ro.product.vendor.device") != "J706F") return {};
    struct stat st{};
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0) return {};
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return {};
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1;
    unsigned char buf[262144];
    for (off_t at = 0; ok && at < st.st_size; ) {
        const auto count = TEMP_FAILURE_RETRY(pread(fd, buf, sizeof(buf), at));
        if (count <= 0 || count > st.st_size - at) {
            ok = false;
            break;
        }
        if (EVP_DigestUpdate(ctx, buf, count) != 1) {
            ok = false;
            break;
        }
        at += count;
    }
    unsigned char digest[SHA256_DIGEST_LENGTH]{};
    unsigned int digestLen = 0;
    if (ok) {
        ok = EVP_DigestFinal_ex(ctx, digest, &digestLen) == 1 &&
             digestLen == SHA256_DIGEST_LENGTH;
    }
    EVP_MD_CTX_free(ctx);
    if (!ok) {
        OPENSSL_cleanse(digest, sizeof(digest));
        return {};
    }
    std::string record = "J706F-raw-v1\ndevice=J706F\npartition=" + std::string(name) + slot +
        "\nbytes=" + std::to_string(st.st_size) + "\nsha256=";
    constexpr char hex[] = "0123456789abcdef";
    for (unsigned int i = 0; i < digestLen; ++i) {
        record += hex[digest[i] >> 4];
        record += hex[digest[i] & 15];
    }
    OPENSSL_cleanse(digest, sizeof(digest));
    return record + "\n";
}

inline std::string rawIdentityFile(const std::string& folder, const std::string& mount) {
    const std::string name = mount.size() > 1 && mount[0] == '/' ? mount.substr(1) : mount;
    return folder + "/.j706f-" + name;
}

inline bool bindRawImage(const std::string& folder, const std::string& mount,
                         const std::string& image, const std::string& device) {
    const char* name = rawMountName(mount);
    if (!name ||
        device != std::string("/dev/block/by-name/") + name + property("ro.boot.slot_suffix"))
        return false;
    int fd = open(image.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    const auto record = rawRecord(mount, fd);
    close(fd);
    if (record.empty()) return false;
    fd = open(rawIdentityFile(folder, mount).c_str(),
              O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    bool ok = TEMP_FAILURE_RETRY(write(fd, record.data(), record.size())) == ssize_t(record.size()) &&
              fsync(fd) == 0;
    return close(fd) == 0 && ok;
}

inline bool matchesRawImage(const std::string& folder, const std::string& mount, int source) {
    const auto expected = rawRecord(mount, source);
    if (expected.empty() || expected.size() > 256) return false;
    int fd = open(rawIdentityFile(folder, mount).c_str(),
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

// Check the v2 layout used by ROW boot images. Reject sparse, truncated,
// recovery and out-of-bounds inputs. This is a format check, not AVB.
inline bool validBootHeader(const unsigned char* data, size_t headerLen, uint64_t totalSize) {
    constexpr size_t page = 4096;
    constexpr size_t headerSize = 1660;
    if (!data || headerLen < page || totalSize < page ||
        memcmp(data, "ANDROID!", 8)) return false;
    auto word = [&](size_t at) {
        uint32_t v;
        memcpy(&v, data + at, sizeof(v));
        return v;
    };
    if (word(36) != page || word(40) != 2 || word(1644) != headerSize ||
        word(24) || word(1632) || word(1636) || word(1640) ||
        word(12) != 0x8000 || word(20) != 0x1000000 ||
        word(32) != 0x100 || word(1652) != 0x1f00000 || word(1656)) return false;
    uint64_t end = page;
    for (uint64_t length : {uint64_t(word(8)), uint64_t(word(16)), uint64_t(word(1648))}) {
        if (!length) return false;
        const uint64_t aligned = (length + page - 1) & ~uint64_t(page - 1);
        if (aligned > UINT64_MAX - end) return false;
        end += aligned;
    }
    return end <= totalSize;
}

inline bool validBoot(const unsigned char* data, size_t size) {
    return validBootHeader(data, size, size);
}

inline bool validRecoveryHeader(const unsigned char* data, size_t headerLen,
                                uint64_t totalSize) {
    constexpr size_t page = 4096;
    constexpr size_t headerSize = 1660;
    if (!data || headerLen < page || totalSize < page ||
        memcmp(data, "ANDROID!", 8)) return false;
    auto word = [&](size_t at) {
        uint32_t v;
        memcpy(&v, data + at, sizeof(v));
        return v;
    };
    auto qword = [&](size_t at) {
        uint64_t v;
        memcpy(&v, data + at, sizeof(v));
        return v;
    };
    if (word(36) != page || word(40) != 2 || word(1644) != headerSize ||
        word(24) || word(12) != 0x8000 || word(20) != 0x1000000 ||
        word(32) != 0x100 || word(1652) != 0x1f00000 || word(1656)) return false;
    const uint64_t kernel = word(8);
    const uint64_t ramdisk = word(16);
    const uint64_t dtb = word(1648);
    const uint64_t recDtboSize = word(1632);
    if (!kernel || !ramdisk || !dtb || !recDtboSize) return false;
    uint64_t end = page;
    auto addAligned = [&](uint64_t length) {
        const uint64_t aligned = (length + page - 1) & ~uint64_t(page - 1);
        if (aligned > UINT64_MAX - end) return false;
        end += aligned;
        return true;
    };
    if (!addAligned(kernel) || !addAligned(ramdisk)) return false;
    if (qword(1636) != end) return false;
    if (!addAligned(recDtboSize) || !addAligned(dtb)) return false;
    return end <= totalSize;
}

inline bool validDtboHeader(const unsigned char* data, size_t headerLen, uint64_t totalSize) {
    if (!data || headerLen < 32 || totalSize < 32) return false;
    auto be32 = [&](size_t at) {
        return (uint32_t(data[at]) << 24) | (uint32_t(data[at + 1]) << 16) |
               (uint32_t(data[at + 2]) << 8) | uint32_t(data[at + 3]);
    };
    const uint32_t magic = be32(0);
    const uint32_t tableTotal = be32(4);
    const uint32_t headerSize = be32(8);
    const uint32_t entrySize = be32(12);
    const uint32_t entryCount = be32(16);
    const uint32_t entriesOffset = be32(20);
    if (magic != 0xd7b7ab1eU || headerSize < 32 ||
        tableTotal < headerSize || uint64_t(tableTotal) > totalSize ||
        entrySize < 32 || entryCount == 0 || entriesOffset < headerSize) return false;
    if (uint64_t(entriesOffset) > uint64_t(tableTotal)) return false;
    const uint64_t entries = uint64_t(entrySize) * uint64_t(entryCount);
    return entries <= uint64_t(tableTotal) - uint64_t(entriesOffset);
}

inline bool validPartitionHeader(const std::string& mount, const unsigned char* data,
                                 size_t headerLen, uint64_t totalSize) {
    if (mount == "/boot") return validBootHeader(data, headerLen, totalSize);
    if (mount == "/recovery") return validRecoveryHeader(data, headerLen, totalSize);
    if (mount == "/dtbo") return validDtboHeader(data, headerLen, totalSize);
    return false;
}

inline bool validateImageFd(const std::string& mount, int fd, uint64_t totalSize) {
    if (fd < 0) return false;
    unsigned char header[4096]{};
    const size_t want = totalSize < sizeof(header) ? static_cast<size_t>(totalSize)
                                                   : sizeof(header);
    size_t got = 0;
    while (got < want) {
        const ssize_t n = TEMP_FAILURE_RETRY(
            pread(fd, header + got, want - got, static_cast<off_t>(got)));
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    if (got >= 4) {
        uint32_t magic = 0;
        memcpy(&magic, header, sizeof(magic));
        if (magic == 0xed26ff3aU) return false;
    }
    return validPartitionHeader(mount, header, got, totalSize);
}

inline bool flashVerifiedImage(const std::string& mount, const std::string& device,
                               const std::string& imagePath, uint64_t partitionBytes) {
    if (lab() || !controlledWriteTarget(mount, device) || partitionBytes == 0) return false;
    int imageFd = open(imagePath.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (imageFd < 0) return false;
    struct stat st{};
    if (fstat(imageFd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        uint64_t(st.st_size) > partitionBytes) {
        close(imageFd);
        return false;
    }
    const uint64_t total = static_cast<uint64_t>(st.st_size);
    if (!validateImageFd(mount, imageFd, total)) {
        close(imageFd);
        return false;
    }
    ScopedBlockWriteUnlock guard;
    if (!guard.unlock(mount, device)) {
        close(imageFd);
        return false;
    }
    int destFd = open(device.c_str(), O_WRONLY | O_CLOEXEC);
    if (destFd < 0) {
        close(imageFd);
        (void)guard.relock();
        return false;
    }
    struct stat dst{};
    if (fstat(destFd, &dst) != 0 || !S_ISBLK(dst.st_mode) ||
        dst.st_rdev != guard.rdev()) {
        close(destFd);
        close(imageFd);
        (void)guard.relock();
        return false;
    }
    std::vector<unsigned char> buf(256 * 1024);
    bool ok = true;
    uint64_t offset = 0;
    while (ok && offset < total) {
        const size_t chunk = (total - offset) < buf.size()
            ? static_cast<size_t>(total - offset) : buf.size();
        size_t got = 0;
        while (got < chunk) {
            const ssize_t n = TEMP_FAILURE_RETRY(
                pread(imageFd, buf.data() + got, chunk - got,
                      static_cast<off_t>(offset + got)));
            if (n <= 0) {
                ok = false;
                break;
            }
            got += static_cast<size_t>(n);
        }
        if (!ok) break;
        if (offset == 0) {
            if (chunk >= 4) {
                uint32_t magic = 0;
                memcpy(&magic, buf.data(), sizeof(magic));
                if (magic == 0xed26ff3aU) {
                    ok = false;
                    break;
                }
            }
            if (!validPartitionHeader(mount, buf.data(), chunk, total)) {
                ok = false;
                break;
            }
        }
        size_t written = 0;
        while (written < chunk) {
            const ssize_t n = TEMP_FAILURE_RETRY(
                write(destFd, buf.data() + written, chunk - written));
            if (n <= 0) {
                ok = false;
                break;
            }
            written += static_cast<size_t>(n);
        }
        offset += chunk;
    }
    if (ok && fsync(destFd) != 0) ok = false;
    if (close(destFd) != 0) ok = false;
    const bool relocked = guard.relock();
    close(imageFd);
    return ok && relocked;
}

inline bool stageBoot(const std::string& path, const std::string& name,
                      const std::string& device) {
    if (!lab() || path != "/tmp/j706f-lab" || name != "candidate.img") return false;
    const auto image = path + "/" + name;
    int fd = open(image.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st{};
    std::vector<unsigned char> data(kBootBytes);
    bool ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size == kBootBytes &&
              TEMP_FAILURE_RETRY(read(fd, data.data(), data.size())) == kBootBytes;
    close(fd);
    if (!ok || !validBoot(data.data(), data.size())) return false;

    // Only stage the bytes that were checked. Never use the selected block
    // device as a destination, even if the source or sidecar changes.
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(data.data(), data.size(), digest);
    std::string expected;
    constexpr char hex[] = "0123456789abcdef";
    for (auto b : digest) {
        expected += hex[b >> 4];
        expected += hex[b & 15];
    }
    expected += "  " + name + "\n";
    fd = open((image + ".sha2").c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    char sidecar[128];
    ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size == off_t(expected.size()) &&
         TEMP_FAILURE_RETRY(read(fd, sidecar, sizeof(sidecar))) == ssize_t(expected.size()) &&
         !memcmp(sidecar, expected.data(), expected.size());
    close(fd);
    if (!ok) return false;

    fd = openBootTarget("/boot", device);
    if (fd < 0) return false;
    ok = TEMP_FAILURE_RETRY(write(fd, data.data(), data.size())) == kBootBytes && !fsync(fd);
    return close(fd) == 0 && ok;
}

inline int runDataHelper(const char* arg, const std::string* stdinData = nullptr) {
    int pipefd[2] = {-1, -1};
    if (stdinData && pipe2(pipefd, O_CLOEXEC) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        if (pipefd[0] >= 0) close(pipefd[0]);
        if (pipefd[1] >= 0) close(pipefd[1]);
        return -1;
    }
    if (pid == 0) {
        if (stdinData) {
            dup2(pipefd[0], STDIN_FILENO);
            close(pipefd[0]);
            close(pipefd[1]);
        }
        char* const argv[] = {
            const_cast<char*>("/system/bin/sh"),
            const_cast<char*>("/system/etc/j706f-data.sh"),
            const_cast<char*>(arg),
            nullptr,
        };
        if (setenv("J706F_DATA_CALLER", "recovery", 1) != 0) _exit(127);
        execv(argv[0], argv);
        _exit(127);
    }
    bool sentAll = true;
    if (stdinData) {
        close(pipefd[0]);
        std::string payload = *stdinData + "\n";
        size_t sent = 0;
        while (sent < payload.size()) {
            const ssize_t n = TEMP_FAILURE_RETRY(
                write(pipefd[1], payload.data() + sent, payload.size() - sent));
            if (n <= 0) {
                sentAll = false;
                break;
            }
            sent += static_cast<size_t>(n);
        }
        OPENSSL_cleanse(&payload[0], payload.size());
        close(pipefd[1]);
    }
    int status = 0;
    if (TEMP_FAILURE_RETRY(waitpid(pid, &status, 0)) < 0) return -1;
    return (sentAll && WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

inline bool prepareReadOnlyData(int& pwTypeOut, bool& unlockedOut) {
    pwTypeOut = 0;
    unlockedOut = false;
    if (lab() || runDataHelper("de-init") != 0) return false;
    int fd = open("/tmp/j706f-lock-type", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[32]{};
    ssize_t n = TEMP_FAILURE_RETRY(read(fd, buf, sizeof(buf) - 1));
    close(fd);
    if (n <= 0) return false;
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
    if (!strcmp(buf, "unlocked")) {
        unlockedOut = true;
        return true;
    }
    if (!strcmp(buf, "password")) { pwTypeOut = 1; return true; }
    if (!strcmp(buf, "pattern")) { pwTypeOut = 2; return true; }
    if (!strcmp(buf, "pin")) { pwTypeOut = 3; return true; }
    return false;
}

inline bool decryptReadOnlyData(const std::string& password) {
    if (lab() || password.empty()) return false;
    return runDataHelper("ce-stdin", &password) == 0;
}

inline bool isPathMounted(const std::string& mountPoint) {
    if (mountPoint.empty()) return false;
    int fd = open("/proc/mounts", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    std::string contents;
    char buf[4096];
    for (;;) {
        const ssize_t n = TEMP_FAILURE_RETRY(read(fd, buf, sizeof(buf)));
        if (n < 0) {
            close(fd);
            return false;
        }
        if (n == 0) break;
        contents.append(buf, static_cast<size_t>(n));
        if (contents.size() > 16 * 1024 * 1024) {
            close(fd);
            return false;
        }
    }
    close(fd);
    size_t start = 0;
    while (start < contents.size()) {
        size_t end = contents.find('\n', start);
        if (end == std::string::npos) end = contents.size();
        size_t pos = start;
        while (pos < end && (contents[pos] == ' ' || contents[pos] == '\t')) ++pos;
        while (pos < end && contents[pos] != ' ' && contents[pos] != '\t') ++pos;
        while (pos < end && (contents[pos] == ' ' || contents[pos] == '\t')) ++pos;
        const size_t secondStart = pos;
        while (pos < end && contents[pos] != ' ' && contents[pos] != '\t') ++pos;
        if (pos > secondStart &&
            contents.compare(secondStart, pos - secondStart, mountPoint) == 0) {
            return true;
        }
        start = end + 1;
    }
    return false;
}

inline bool lockReadOnlyDataStrict() {
    if (lab()) return false;
    return runDataHelper("lock") == 0 && !isPathMounted("/data") &&
           !isPathMounted("/sdcard") && !isPathMounted("/vendor") &&
           access("/tmp/j706f-relocking", F_OK) != 0 && errno == ENOENT;
}

inline void lockReadOnlyData() {
    (void)lockReadOnlyDataStrict();
}

inline bool isReadOnlyInternalMedia() {
    if (lab()) return false;
    int ufd = open("/dev/block/by-name/userdata", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    int ro = 0;
    struct stat ust{}, sst{};
    struct statvfs vfs{};
    bool ok = ufd >= 0 && !fstat(ufd, &ust) && S_ISBLK(ust.st_mode) &&
              !ioctl(ufd, BLKROGET, &ro) && ro == 1 &&
              !stat("/sdcard", &sst) && S_ISDIR(sst.st_mode) && sst.st_dev == ust.st_rdev &&
              !statvfs("/sdcard", &vfs) && (vfs.f_flag & ST_RDONLY);
    if (ufd >= 0) close(ufd);
    return ok;
}

}  // namespace j706f
