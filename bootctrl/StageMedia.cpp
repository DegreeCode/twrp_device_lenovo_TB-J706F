// Stage one explicitly named probe file from already unlocked storage.
// Never request credentials or keys. Do not mount or expose the source tree.
#include <android-base/unique_fd.h>
#include <cutils/properties.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/fscrypt.h>
#include <linux/magic.h>
#include <linux/loop.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/vfs.h>
#include <unistd.h>

#include <initializer_list>
#include <cstdio>
#include <cstring>

using android::base::unique_fd;
constexpr int kInput = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;

static bool activePolicy(int fd) {
    fscrypt_get_policy_ex_arg policy{};
    policy.policy_size = sizeof(policy.policy);
    if (ioctl(fd, FS_IOC_GET_ENCRYPTION_POLICY_EX, &policy)) return false;
    fscrypt_get_key_status_arg status{};
    if (policy.policy.version == FSCRYPT_POLICY_V1) {
        status.key_spec.type = FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR;
        memcpy(status.key_spec.u.descriptor, policy.policy.v1.master_key_descriptor,
               FSCRYPT_KEY_DESCRIPTOR_SIZE);
    } else if (policy.policy.version == FSCRYPT_POLICY_V2) {
        status.key_spec.type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER;
        memcpy(status.key_spec.u.identifier, policy.policy.v2.master_key_identifier,
               FSCRYPT_KEY_IDENTIFIER_SIZE);
    } else {
        return false;
    }
    return !ioctl(fd, FS_IOC_GET_ENCRYPTION_KEY_STATUS, &status) &&
           status.status == FSCRYPT_KEY_STATUS_PRESENT;
}

// On hardware the optional scratch probe is bound to the actual tmpfs
// inode. A loop number alone is not sufficient proof of a RAM backing file.
static bool ramFixture(int fd) {
    struct stat disk{}, backing{};
    struct statfs fs{};
    loop_info64 info{};
    constexpr char file[] = "/tmp/j706f-fbe.img";
    return !fstat(fd, &disk) && S_ISBLK(disk.st_mode) &&
           !ioctl(fd, LOOP_GET_STATUS64, &info) && !info.lo_offset &&
           !lstat(file, &backing) && S_ISREG(backing.st_mode) && backing.st_nlink == 1 &&
           backing.st_size == 32 * 1024 * 1024 && !statfs(file, &fs) &&
           fs.f_type == TMPFS_MAGIC && info.lo_device == backing.st_dev &&
           info.lo_inode == backing.st_ino;
}

static bool stage(bool lab, bool scratch) {
    char serial[PROPERTY_VALUE_MAX]{}, marker[PROPERTY_VALUE_MAX]{};
    property_get("ro.boot.serialno", serial, "");
    property_get("ro.boot.j706f_lab", marker, "");
    if (lab && (strcmp(serial, "lab") || strcmp(marker, "1"))) return false;
    if (!lab && marker[0]) return false;

    const bool fixture = lab || scratch;
    unique_fd disk(open(fixture ? "/dev/block/loop18" : "/dev/block/by-name/userdata",
                        O_RDONLY | O_NONBLOCK | O_CLOEXEC));
    struct stat block{}, st{};
    if (!disk.ok() || fstat(disk, &block) || !S_ISBLK(block.st_mode)) return false;
    if (scratch && !ramFixture(disk)) return false;
    unique_fd dir(open(fixture ? "/tmp/lab-fbe" : "/data", kInput | O_DIRECTORY));
    if (!dir.ok() || fstat(dir, &st) || st.st_dev != block.st_rdev) return false;
    if (!fixture) {
        int ro = 0;
        struct statvfs mount{};
        if (ioctl(disk, BLKROGET, &ro) || ro != 1 || fstatvfs(dir, &mount) ||
            !(mount.f_flag & ST_RDONLY)) return false;
        for (const char* component : {"media", "0", "Download"}) {
            dir.reset(openat(dir, component, kInput | O_DIRECTORY));
            if (!dir.ok() || fstat(dir, &st) || st.st_dev != block.st_rdev) return false;
        }
    } else {
        dir.reset(openat(dir, "private", kInput | O_DIRECTORY));
    }
    if (!dir.ok() || !activePolicy(dir)) return false;
    unique_fd src(openat(dir, fixture ? "content" : "J706F-TEST.BIN", kInput));
    if (!src.ok() || fstat(src, &st) || st.st_dev != block.st_rdev || !S_ISREG(st.st_mode) ||
        st.st_nlink != 1 || st.st_size <= 0 || st.st_size > 16 * 1024 * 1024 ||
        !activePolicy(src)) return false;

    struct statfs fs{};
    if (statfs("/tmp", &fs) || fs.f_type != TMPFS_MAGIC) return false;
    constexpr char partial[] = "/tmp/j706f-export.partial";
    constexpr char target[] = "/tmp/j706f-export.bin";
    unique_fd out(open(partial, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600));
    if (!out.ok()) return false;
    char buf[16384];
    off_t remaining = st.st_size;
    while (remaining > 0) {
        ssize_t n = TEMP_FAILURE_RETRY(read(src, buf, sizeof(buf)));
        if (n <= 0 || n > remaining || TEMP_FAILURE_RETRY(write(out, buf, n)) != n) break;
        remaining -= n;
    }
    bool ok = remaining == 0 && activePolicy(src) && !fsync(out) && !link(partial, target);
    unlink(partial);
    return ok;
}

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    const bool lab = !strcmp(argv[1], "--lab");
    const bool scratch = !strcmp(argv[1], "--ram-probe");
    if (!lab && !scratch && strcmp(argv[1], "--probe-file")) return 2;
    if (!stage(lab, scratch)) {
        fputs("J706F: export unavailable, no unlocked read-only probe source\n", stderr);
        return 1;
    }
    puts("J706F: staged probe in RAM");
    return 0;
}
