// Read-only multi-firmware security profile CLI for TB-J706F recovery.
#include "RomProfile.h"
#include "F2fsCheckpoint.h"

#include <cstdio>
#include <cstring>
#include <linux/fs.h>
#include <string>
#include <sys/ioctl.h>

namespace {

bool checkUserdataF2fs() {
    const int fd = open("/dev/block/by-name/userdata", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st{}, physical{};
    uint64_t bytes = 0;
    int ro = 0;
    const bool ok = !fstat(fd, &st) && S_ISBLK(st.st_mode) &&
                    !lstat("/dev/block/sda15", &physical) && S_ISBLK(physical.st_mode) &&
                    st.st_rdev == physical.st_rdev &&
                    !ioctl(fd, BLKROGET, &ro) && ro == 1 &&
                    !ioctl(fd, BLKGETSIZE64, &bytes) &&
                    j706f::f2fs::cleanSingleDevice(fd, bytes);
    close(fd);
    return ok;
}

std::string sanitize(const std::string& value, bool mountOptions = false) {
    std::string out;
    out.reserve(value.size());
    for (char c : value) {
        const bool allowed =
            (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '/' ||
            c == ',' || c == ':' || c == '-' || (mountOptions && c == '=');
        out.push_back(allowed ? c : '_');
    }
    return out;
}

void printSummary(const RomProfileResult& result) {
    std::printf("profile_id=%s\n", result.profile_id.c_str());
    std::printf("pin_mode=%s\n", result.pin_mode.c_str());
    std::printf("pin_file=%s\n", result.pin_file.c_str());
    std::printf("vendor_device=%s\n", result.vendor_device.c_str());
    std::printf("vendor_sdk=%d\n", result.vendor_sdk);
    std::printf("hal_keymaster=%s\n", result.hal_keymaster.c_str());
    std::printf("hal_gatekeeper=%s\n", result.hal_gatekeeper.c_str());
    std::printf("fstab_source=%s\n", result.fstab_source.c_str());
    std::printf("data_fs=%s\n", result.data_fs.c_str());
    std::printf("data_mount_opts=%s\n", result.data_mount_opts.c_str());
    std::printf("fileencryption=%s\n", result.fileencryption.c_str());
    std::printf("metadata_encryption=%s\n", result.metadata_encryption.c_str());
    std::printf("elf_verified=%d\n", result.elf_verified ? 1 : 0);
    std::printf("unlock_supported=%d\n", result.unlock_supported ? 1 : 0);
    std::printf("reason=%s\n", result.reason.c_str());
}

void printEnv(const RomProfileResult& result) {
    const char* unlock = result.unlock_supported ? "1" : "0";
    std::printf("PROFILE_ID=%s\n", sanitize(result.profile_id).c_str());
    std::printf("PIN_MODE=%s\n", sanitize(result.pin_mode).c_str());
    std::printf("PIN_FILE=%s\n", sanitize(result.pin_file).c_str());
    std::printf("HAL_KEYMASTER=%s\n", sanitize(result.hal_keymaster).c_str());
    std::printf("DATA_FS=%s\n", sanitize(result.data_fs).c_str());
    std::printf("DATA_MOUNT_OPTS=%s\n", sanitize(result.data_mount_opts, true).c_str());
    std::printf("UNLOCK_SUPPORTED=%s\n", unlock);
    std::printf("REASON=%s\n", sanitize(result.reason).c_str());
}

}  // namespace

int main(int argc, char** argv) {
    if (argc == 2 && !std::strcmp(argv[1], "--check-f2fs")) {
        if (checkUserdataF2fs()) return 0;
        std::fprintf(stderr, "J706F: cannot verify a clean read-only F2FS checkpoint\n");
        return 1;
    }
    if (argc < 2 || argc > 3) {
        std::fprintf(stderr,
                     "usage: j706f-profile --inspect|--check|--env [vendor_root] or --check-f2fs\n");
        return 2;
    }
    const std::string mode(argv[1]);
    if (mode != "--inspect" && mode != "--check" && mode != "--env") {
        std::fprintf(stderr,
                     "usage: j706f-profile --inspect|--check|--env [vendor_root]\n");
        return 2;
    }
    const std::string vendorRoot = argc == 3 ? argv[2] : "/vendor";
    const RomProfileResult result = detectRomProfile(vendorRoot);
    const bool accepted =
        result.profile_id != "unknown" && result.elf_verified &&
        result.unlock_supported;
    if (mode == "--inspect") {
        printSummary(result);
        return result.profile_id != "unknown" ? 0 : 1;
    }
    if (mode == "--check") {
        printSummary(result);
        if (accepted) return 0;
        const std::string reason =
            result.reason.empty() ? "unknown" : result.reason;
        std::fprintf(stderr, "J706F: profile rejected (%s)\n", reason.c_str());
        return 1;
    }
    printEnv(result);
    return accepted ? 0 : 1;
}
