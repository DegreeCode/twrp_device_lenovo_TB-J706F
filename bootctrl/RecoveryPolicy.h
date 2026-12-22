#pragma once

#include <fcntl.h>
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

}  // namespace j706f
