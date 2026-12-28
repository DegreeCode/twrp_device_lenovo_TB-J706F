// Diagnostics for the fixed recovery /vendor mount. Never print paths from
// procfs, command lines, service arguments, mapped filenames or key IDs.
#pragma once

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <string>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysmacros.h>
#include <unistd.h>

namespace j706f::vendor {

inline bool onDevice(const std::string& path, dev_t dev) {
    struct stat st{};
    return stat(path.c_str(), &st) == 0 && st.st_dev == dev;
}

inline bool numeric(const char* s) {
    return *s && strspn(s, "0123456789") == strlen(s);
}

// A device match is a lead, not proof of ownership of a particular mount.
// Include namespace differences and scan failures to make that visible.
inline void describeUsers(dev_t dev) {
    char line[4096];
    unsigned children = 0, mounts = 0, inaccessible = 0, matches = 0;
    FILE* info = fopen("/proc/self/mountinfo", "re");
    if (info) {
        while (fgets(line, sizeof(line), info)) {
            unsigned maj, min;
            char path[1024];
            if (sscanf(line, "%*s %*s %u:%u %*s %1023s", &maj, &min, path) != 3) continue;
            if (makedev(maj, min) == dev) ++mounts;
            if (!strncmp(path, "/vendor/", 8)) ++children;
        }
        fclose(info);
    } else {
        ++inaccessible;
    }
    struct stat self{};
    const bool haveNs = stat("/proc/self/ns/mnt", &self) == 0;
    DIR* proc = opendir("/proc");
    if (!proc) {
        std::fprintf(stderr, "J706F: vendor proc scan failed errno=%d\n", errno);
        return;
    }
    while (auto* p = readdir(proc)) {
        if (!numeric(p->d_name)) continue;
        const std::string prefix = std::string("/proc/") + p->d_name + "/";
        unsigned fds = 0, maps = 0;
        DIR* dir = opendir((prefix + "fd").c_str());
        if (dir) {
            while (auto* f = readdir(dir)) {
                if (numeric(f->d_name) && onDevice(prefix + "fd/" + f->d_name, dev)) ++fds;
            }
            closedir(dir);
        } else if (errno != ENOENT) {
            ++inaccessible;
        }
        FILE* fp = fopen((prefix + "maps").c_str(), "re");
        if (fp) {
            while (fgets(line, sizeof(line), fp)) {
                unsigned maj, min;
                if (sscanf(line, "%*s %*s %*s %x:%x", &maj, &min) == 2 &&
                    makedev(maj, min) == dev) ++maps;
            }
            fclose(fp);
        } else if (errno != ENOENT) {
            ++inaccessible;
        }
        const bool cwd = onDevice(prefix + "cwd", dev);
        const bool exe = onDevice(prefix + "exe", dev);
        const bool root = onDevice(prefix + "root", dev);
        if (!(fds || maps || cwd || exe || root)) continue;
        struct stat ns{};
        const int same = haveNs && !stat((prefix + "ns/mnt").c_str(), &ns)
                             ? (ns.st_ino == self.st_ino) : -1;
        ++matches;
        std::fprintf(stderr, "J706F: vendor candidate pid=%s same_ns=%d fd=%u maps=%u cwd=%d exe=%d root=%d\n",
                     p->d_name, same, fds, maps, cwd, exe, root);
    }
    closedir(proc);
    std::fprintf(stderr, "J706F: vendor scan mounts=%u submounts=%u candidates=%u inaccessible=%u\n",
                 mounts, children, matches, inaccessible);
}

inline bool unmountChecked(dev_t device) {
    for (int attempt = 1; attempt <= 6; ++attempt) {
        struct stat st{};
        struct statvfs fs{};
        if (lstat("/vendor", &st) || !S_ISDIR(st.st_mode) || st.st_dev != device ||
            statvfs("/vendor", &fs) || !(fs.f_flag & ST_RDONLY)) {
            std::fprintf(stderr, "J706F: refusing unexpected vendor mount\n");
            return false;
        }
        if (umount2("/vendor", 0) == 0) return true;
        const int err = errno;
        std::fprintf(stderr, "J706F: vendor umount attempt=%d errno=%d (%s)\n",
                     attempt, err, strerror(err));
        if (err != EBUSY || attempt == 6) {
            describeUsers(device);
            return false;
        }
        usleep(100000);
    }
    return false;
}

inline bool unmountSlot(const char* suffix) {
    if (strcmp(suffix, "_a") && strcmp(suffix, "_b")) return false;
    const std::string path = std::string("/dev/block/mapper/vendor") + suffix;
    int fd = open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        std::fprintf(stderr, "J706F: vendor mapper unavailable errno=%d\n", errno);
        return false;
    }
    struct stat st{};
    int ro = 0;
    const bool valid = !fstat(fd, &st) && S_ISBLK(st.st_mode) &&
                       !ioctl(fd, BLKROGET, &ro) && ro == 1;
    close(fd);
    if (!valid) {
        std::fprintf(stderr, "J706F: vendor mapper is not read-only\n");
        return false;
    }
    return unmountChecked(st.st_rdev);
}

}  // namespace j706f::vendor
