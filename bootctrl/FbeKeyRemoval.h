// Idempotent removal for both fscrypt policy versions. Never log key identifiers.
#pragma once

#include <cerrno>
#include <cstdio>
#include <linux/fscrypt.h>
#include <sys/ioctl.h>
#include <unistd.h>

namespace j706f {

inline bool evictAndVerify(int fd, const fscrypt_key_specifier& spec) {
    // The last inode can disappear between GET_STATUS and REMOVE. A second
    // REMOVE may then return ENOKEY. Only a verified ABSENT is success.
    constexpr int retries = 10;
    for (int attempt = 0; attempt <= retries; ++attempt) {
        fscrypt_get_key_status_arg status{};
        status.key_spec = spec;
        if (ioctl(fd, FS_IOC_GET_ENCRYPTION_KEY_STATUS, &status) != 0) {
            std::fprintf(stderr, "J706F: fscrypt status failed errno=%d\n", errno);
            return false;
        }
        if (status.status == FSCRYPT_KEY_STATUS_ABSENT) return true;
        if (status.status != FSCRYPT_KEY_STATUS_PRESENT &&
            status.status != FSCRYPT_KEY_STATUS_INCOMPLETELY_REMOVED) {
            std::fprintf(stderr, "J706F: unexpected fscrypt status=%u\n", status.status);
            return false;
        }
        if (attempt == retries) break;
        fscrypt_remove_key_arg remove{};
        remove.key_spec = spec;
        if (ioctl(fd, FS_IOC_REMOVE_ENCRYPTION_KEY, &remove) != 0 && errno != ENOKEY) {
            std::fprintf(stderr, "J706F: fscrypt removal failed errno=%d\n", errno);
            return false;
        }
        if (remove.removal_status_flags & ~FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY) {
            std::fprintf(stderr, "J706F: fscrypt removal refused flags=0x%x\n",
                         remove.removal_status_flags);
            return false;
        }
        if (remove.removal_status_flags || attempt) usleep(100000);
    }
    std::fprintf(stderr, "J706F: fscrypt key still in use after bounded removal\n");
    return false;
}

}  // namespace j706f
