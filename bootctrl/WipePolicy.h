#pragma once

#include "RecoveryPolicy.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace j706f {

namespace wipe_detail {

inline bool setError(std::string* err, const std::string& message) {
    if (err) *err = message;
    return false;
}

inline bool sameProtectedDevice(const struct stat& target, const char* name) {
    struct stat other{};
    const std::string canonical = std::string("/dev/block/by-name/") + name;
    return stat(canonical.c_str(), &other) == 0 && S_ISBLK(other.st_mode) &&
           other.st_rdev == target.st_rdev;
}

template <typename Check>
inline bool inspectProtectedGroup(const char* const* names, size_t count,
                                  bool requireDistinct, Check check) {
    bool ok = true;
    std::vector<dev_t> devices;
    for (size_t i = 0; i < count; ++i) {
        const std::string path = std::string("/dev/block/by-name/") + names[i];
        int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            ok = false;
            continue;
        }
        struct stat st{};
        bool good = fstat(fd, &st) == 0 && S_ISBLK(st.st_mode) && check(fd);
        if (good && requireDistinct) {
            if (std::find(devices.begin(), devices.end(), st.st_rdev) !=
                devices.end()) {
                good = false;
            } else {
                devices.push_back(st.st_rdev);
            }
        }
        close(fd);
        if (!good) ok = false;
    }
    return ok;
}

inline bool checkProtectedGroupRo(const char* const* names, size_t count) {
    return inspectProtectedGroup(names, count, true, [](int fd) {
        int state = 0;
        return ioctl(fd, BLKROGET, &state) == 0 && state == 1;
    });
}

inline bool verifyProtectedGroup(const char* const* names, size_t count,
                                 bool requireDistinct, std::string* err) {
    const bool ok = inspectProtectedGroup(names, count, requireDistinct, [](int fd) {
        int lock = 1;
        int state = 0;
        return ioctl(fd, BLKROSET, &lock) == 0 &&
               ioctl(fd, BLKROGET, &state) == 0 && state == 1;
    });
    return ok || setError(err, "protected partition read-only verification failed");
}

inline bool verifyPermanentProtectedRo(std::string* err = nullptr) {
    return verifyProtectedGroup(kPermanentProtectedNames,
                                kPermanentProtectedCount, false, err);
}

inline bool lockTypeUnlocked(std::string* err) {
    int fd = open("/tmp/j706f-lock-type",
                  O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return setError(err, "lock type unavailable");
    char buf[32]{};
    const ssize_t n = TEMP_FAILURE_RETRY(read(fd, buf, sizeof(buf) - 1));
    close(fd);
    if (n <= 0) return setError(err, "invalid lock type");
    std::string value(buf, static_cast<size_t>(n));
    while (!value.empty() &&
           (value.back() == '\n' || value.back() == '\r')) {
        value.pop_back();
    }
    if (value != "unlocked") {
        return setError(err, "data session is not unlocked");
    }
    return true;
}

inline constexpr int kMaxWipeDepth = 128;

inline bool removeContentsAt(int dirfd, bool preserveMedia, int depth,
                             const std::string& directory, std::string* err) {
    if (depth > kMaxWipeDepth) {
        close(dirfd);
        return setError(err, "wipe depth limit exceeded in " + directory);
    }
    DIR* dir = fdopendir(dirfd);
    if (!dir) {
        close(dirfd);
        return setError(err, "cannot open directory " + directory);
    }
    bool ok = true;
    for (;;) {
        errno = 0;
        struct dirent* entry = readdir(dir);
        if (!entry) {
            if (errno != 0) {
                setError(err, "cannot read directory " + directory);
                ok = false;
            }
            break;
        }
        const char* name = entry->d_name;
        if (std::strcmp(name, ".") == 0 || std::strcmp(name, "..") == 0) {
            continue;
        }
        if (preserveMedia && std::strcmp(name, "media") == 0) continue;
        const std::string child = directory + "/" + name;
        struct stat st{};
        if (fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            setError(err, "cannot inspect " + child);
            ok = false;
            break;
        }
        if (S_ISDIR(st.st_mode)) {
            int childFd = openat(dirfd, name,
                                 O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (childFd < 0) {
                setError(err, "cannot open directory " + child);
                ok = false;
                break;
            }
            if (!removeContentsAt(childFd, false, depth + 1, child, err)) {
                ok = false;
                break;
            }
            if (unlinkat(dirfd, name, AT_REMOVEDIR) != 0) {
                setError(err, "cannot remove directory " + child);
                ok = false;
                break;
            }
        } else {
            if (unlinkat(dirfd, name, 0) != 0) {
                setError(err, "cannot remove " + child);
                ok = false;
                break;
            }
        }
    }
    if (closedir(dir) != 0 && ok) {
        setError(err, "cannot close directory " + directory);
        ok = false;
    }
    return ok;
}

inline bool removeContentsNoFollow(const std::string& directory,
                                   bool preserveMedia, std::string* err) {
    int fd = open(directory.c_str(),
                  O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return setError(err, "cannot open directory " + directory);
    return removeContentsAt(fd, preserveMedia, 0, directory, err);
}

}  // namespace wipe_detail

inline bool isWipeAllowedBlock(const std::string& path) {
    if (path != "/dev/block/by-name/userdata" &&
        path != "/dev/block/by-name/metadata") {
        return false;
    }
    struct stat st{};
    if (stat(path.c_str(), &st) != 0 || !S_ISBLK(st.st_mode)) return false;
    if (permanentProtectedBlock(path)) return false;
    if (wipe_detail::sameProtectedDevice(st, "misc")) return false;
    for (size_t i = 0; i < kPermanentProtectedCount; ++i) {
        if (wipe_detail::sameProtectedDevice(st,
                                             kPermanentProtectedNames[i])) {
            return false;
        }
    }
    return true;
}

inline bool checkAll33ProtectedRo() {
    return wipe_detail::checkProtectedGroupRo(kAll33ProtectedNames, kAll33ProtectedCount);
}

inline bool verifyAll33ProtectedRo() {
    return wipe_detail::verifyProtectedGroup(
        kAll33ProtectedNames, kAll33ProtectedCount, true, nullptr);
}

class ScopedWipeUnlock {
public:
    ScopedWipeUnlock() = default;
    ScopedWipeUnlock(const ScopedWipeUnlock&) = delete;
    ScopedWipeUnlock& operator=(const ScopedWipeUnlock&) = delete;
    ~ScopedWipeUnlock() { (void)relock(); }

    bool unlock(const std::string& device) {
        if (lab() || property("ro.product.vendor.device") != "J706F" ||
            fd_ >= 0 || !isWipeAllowedBlock(device)) {
            return false;
        }
        int fd = open(device.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) return false;
        struct stat st{};
        if (fstat(fd, &st) != 0 || !S_ISBLK(st.st_mode)) {
            close(fd);
            return false;
        }
        bool protectedAlias = wipe_detail::sameProtectedDevice(st, "misc");
        for (size_t i = 0;
             !protectedAlias && i < kPermanentProtectedCount; ++i) {
            protectedAlias = wipe_detail::sameProtectedDevice(
                st, kPermanentProtectedNames[i]);
        }
        if (protectedAlias) {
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
        const bool verified =
            ioctl(fd_, BLKROGET, &state) == 0 && state == 1;
        close(fd_);
        fd_ = -1;
        rdev_ = 0;
        return set && verified;
    }

private:
    int fd_ = -1;
    dev_t rdev_ = 0;
};

inline bool hasFbeMetadata(const std::string& root) {
    struct stat st{};
    errno = 0;
    return lstat((root + "/unencrypted").c_str(), &st) == 0 || errno != ENOENT;
}

inline constexpr char kFbeWipeError[] =
    "refusing media-preserving wipe on FBE /data; use Format Data";

inline bool wipeDirectoryPreservingMedia(const std::string& data_root,
                                         std::string* err = nullptr) {
    if (err) err->clear();
    if (data_root.empty() || data_root == "/") {
        return wipe_detail::setError(err, "refusing unsafe data root");
    }
    struct stat st{};
    if (lstat(data_root.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
        return wipe_detail::setError(err, "data root is not a directory");
    }
    if (hasFbeMetadata(data_root)) return wipe_detail::setError(err, kFbeWipeError);
    return wipe_detail::removeContentsNoFollow(data_root, true, err);
}

inline int runExecWait(const std::vector<std::string>& argv) {
    if (argv.empty()) return -1;
    std::vector<char*> args;
    args.reserve(argv.size() + 1);
    for (const auto& arg : argv) {
        args.push_back(const_cast<char*>(arg.c_str()));
    }
    args.push_back(nullptr);
    const pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        execv(args[0], args.data());
        _exit(127);
    }
    int status = 0;
    if (TEMP_FAILURE_RETRY(waitpid(pid, &status, 0)) < 0) return -1;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return -1;
}

inline bool controlledFactoryReset(std::string* err = nullptr) {
    if (err) err->clear();
    if (lab()) return wipe_detail::setError(err, "factory reset denied in lab");
    if (property("ro.product.vendor.device") != "J706F") {
        return wipe_detail::setError(err, "factory reset denied on device");
    }
    if (!isPathMounted("/data")) {
        return wipe_detail::setError(err, "/data is not mounted");
    }
    if (hasFbeMetadata("/data")) return wipe_detail::setError(err, kFbeWipeError);
    if (!wipe_detail::lockTypeUnlocked(err)) return false;
    if (!wipe_detail::verifyPermanentProtectedRo(err)) return false;
    if (isPathMounted("/sdcard") && umount("/sdcard") != 0) {
        return wipe_detail::setError(err, "cannot unmount /sdcard");
    }

    ScopedWipeUnlock guard;
    if (!guard.unlock("/dev/block/by-name/userdata")) {
        (void)verifyAll33ProtectedRo();
        return wipe_detail::setError(err, "cannot unlock userdata");
    }
    bool ok = true;
    auto record = [&](const std::string& message) {
        if (ok) wipe_detail::setError(err, message);
        ok = false;
    };
    struct stat dataSt{};
    if (stat("/data", &dataSt) != 0 || dataSt.st_dev != guard.rdev()) {
        record("data mount does not match userdata");
    }
    bool remountedReadWrite = false;
    if (ok && mount("/dev/block/by-name/userdata", "/data", nullptr, MS_REMOUNT,
                    nullptr) != 0) {
        record("cannot remount /data read-write");
    } else if (ok) {
        remountedReadWrite = true;
    }
    std::string wipeErr;
    if (ok) {
        if (!wipeDirectoryPreservingMedia("/data", &wipeErr)) {
            record(wipeErr.empty() ? "cannot wipe /data" : wipeErr);
        }
    }
    sync();
    if (remountedReadWrite) {
        if (mount("/dev/block/by-name/userdata", "/data", nullptr,
                  MS_REMOUNT | MS_RDONLY, nullptr) != 0) {
            record("cannot remount /data read-only");
        }
    }
    // Key eviction requires BLKROGET == 1, even after a failed remount.
    if (!guard.relock()) record("cannot relock userdata");
    if (!lockReadOnlyDataStrict()) record("cannot lock read-only data session");
    if (!verifyAll33ProtectedRo()) record("33 protected partitions not read-only");
    return ok;
}

inline bool controlledFormatData(std::string* err = nullptr) {
    if (err) err->clear();
    if (lab()) return wipe_detail::setError(err, "format data denied in lab");
    if (property("ro.product.vendor.device") != "J706F") {
        return wipe_detail::setError(err, "format data denied on device");
    }
    if (!lockReadOnlyDataStrict()) {
        return wipe_detail::setError(err, "cannot lock read-only data session");
    }
    const std::string userdata = "/dev/block/by-name/userdata";
    const std::string metadata = "/dev/block/by-name/metadata";
    if (!isWipeAllowedBlock(userdata) || !isWipeAllowedBlock(metadata)) {
        return wipe_detail::setError(err, "wipe target blocked by policy");
    }
    struct stat ust{}, mst{};
    if (stat(userdata.c_str(), &ust) != 0 || !S_ISBLK(ust.st_mode) ||
        stat(metadata.c_str(), &mst) != 0 || !S_ISBLK(mst.st_mode) ||
        ust.st_rdev == mst.st_rdev) {
        return wipe_detail::setError(err,
                                     "userdata and metadata are not distinct");
    }
    if (!verifyAll33ProtectedRo()) {
        return wipe_detail::setError(err,
                                     "33 protected partitions not read-only");
    }
    if (access("/system/bin/mke2fs", X_OK) != 0 ||
        access("/system/bin/make_f2fs", X_OK) != 0) {
        return wipe_detail::setError(err, "filesystem formatter unavailable");
    }

    bool ok = true;
    auto record = [&](const std::string& message) {
        if (ok) wipe_detail::setError(err, message);
        ok = false;
    };
    auto formatPartition = [&](const std::string& device,
                               const std::vector<std::string>& command) {
        ScopedWipeUnlock unlock;
        if (!unlock.unlock(device)) {
            record("cannot unlock " + device);
            return false;
        }
        const int status = runExecWait(command);
        const bool relocked = unlock.relock();
        if (status != 0) {
            record("formatter failed for " + device);
            return false;
        }
        if (!relocked) {
            record("cannot relock " + device);
            return false;
        }
        return true;
    };

    if (ok &&
        !formatPartition(metadata,
                         {"/system/bin/mke2fs", "-t", "ext4", "-F", "-b",
                          "4096", "/dev/block/by-name/metadata"})) {
        ok = false;
    }
    if (ok &&
        !formatPartition(userdata,
                         {"/system/bin/make_f2fs", "-f", "-g", "android", "-O",
                          "encrypt,extra_attr,inode_checksum,sb_checksum,quota,"
                          "project_quota",
                          "/dev/block/by-name/userdata"})) {
        ok = false;
    }
    if (!verifyAll33ProtectedRo()) {
        record("33 protected partitions not read-only");
    }
    return ok;
}

}  // namespace j706f
