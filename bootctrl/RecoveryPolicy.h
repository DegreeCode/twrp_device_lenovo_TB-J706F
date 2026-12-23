#pragma once

#include <fcntl.h>
#include <openssl/crypto.h>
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

// Block aliases too, before mount helpers, fsck or formatting can run.
inline bool privateBlock(const std::string& path) {
    if (path.empty()) return false;
    struct stat target{};
    const bool block = stat(path.c_str(), &target) == 0 && S_ISBLK(target.st_mode);
    // A partition name alone does not prove it contains a DRM key. Deny
    // opaque factory state as well as the documented private volumes.
    for (const char* name : {"userdata", "metadata", "persist", "misc", "ssd",
                             "keystore", "frp", "fpinfo", "lenovocust", "lenovoraw",
                             "cdt", "ddr", "devinfo", "dip", "spunvm", "limits",
                             "uefivarstore", "secdata", "modemst1", "modemst2", "fsg", "fsc"}) {
        const std::string canonical = std::string("/dev/block/by-name/") + name;
        if (path == name || path == canonical) return true;
        struct stat original{};
        if (block && stat(canonical.c_str(), &original) == 0 &&
            S_ISBLK(original.st_mode) && original.st_rdev == target.st_rdev) return true;
    }
    return false;
}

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
// Check the v2 layout used by ROW boot images. Reject sparse, truncated,
// recovery and out-of-bounds inputs. This is a format check, not AVB.
inline bool validBoot(const unsigned char* data, size_t size) {
    constexpr size_t page = 4096;
    if (size < page || memcmp(data, "ANDROID!", 8)) return false;
    auto word = [&](size_t at) {
        uint32_t v;
        memcpy(&v, data + at, sizeof(v));
        return v;
    };
    if (word(36) != page || word(40) != 2 || word(1644) != 1660 ||
        word(24) || word(1632) || word(1636) || word(1640) ||
        word(12) != 0x8000 || word(20) != 0x1000000 ||
        word(32) != 0x100 || word(1652) != 0x1f00000 || word(1656)) return false;
    uint64_t end = page;
    for (uint64_t length : {word(8), word(16), word(1648)}) {
        if (!length) return false;
        end += (length + page - 1) & ~uint64_t(page - 1);
    }
    return end <= size;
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
        execv(argv[0], argv);
        _exit(127);
    }
    if (stdinData) {
        close(pipefd[0]);
        std::string payload = *stdinData + "\n";
        (void)TEMP_FAILURE_RETRY(write(pipefd[1], payload.data(), payload.size()));
        OPENSSL_cleanse(&payload[0], payload.size());
        close(pipefd[1]);
    }
    int status = 0;
    if (TEMP_FAILURE_RETRY(waitpid(pid, &status, 0)) < 0) return -1;
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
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

inline void lockReadOnlyData() {
    if (lab()) return;
    (void)runDataHelper("lock");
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
