// Read-only wipe/format policy audit and safe wipe helper for TB-J706F.
#include "WipePolicy.h"

#include <cstdio>
#include <cstdlib>
#include <string>
#include <unistd.h>

namespace {

int checkPolicy() {
    bool permanentBlocked = true;
    for (size_t i = 0; i < j706f::kPermanentProtectedCount; ++i) {
        const std::string path =
            std::string("/dev/block/by-name/") +
            j706f::kPermanentProtectedNames[i];
        if (!j706f::permanentProtectedBlock(path) ||
            j706f::isWipeAllowedBlock(path)) {
            permanentBlocked = false;
        }
    }
    const bool miscBlocked =
        !j706f::isWipeAllowedBlock("/dev/block/by-name/misc");
    const std::string userdata = "/dev/block/by-name/userdata";
    const std::string metadata = "/dev/block/by-name/metadata";
    struct stat ust{}, mst{};
    const bool distinct =
        j706f::isWipeAllowedBlock(userdata) &&
        j706f::isWipeAllowedBlock(metadata) &&
        stat(userdata.c_str(), &ust) == 0 && S_ISBLK(ust.st_mode) &&
        stat(metadata.c_str(), &mst) == 0 && S_ISBLK(mst.st_mode) &&
        ust.st_rdev != mst.st_rdev;
    const bool formatters = access("/system/bin/mke2fs", X_OK) == 0 &&
                            access("/system/bin/make_f2fs", X_OK) == 0;
    const bool all33 = j706f::verifyAll33ProtectedRo();
    const bool ok = permanentBlocked && miscBlocked && distinct &&
                    formatters && all33;

    std::printf("permanent_19_blocked=%d\n", permanentBlocked ? 1 : 0);
    std::printf("misc_blocked=%d\n", miscBlocked ? 1 : 0);
    std::printf("userdata_metadata_distinct=%d\n", distinct ? 1 : 0);
    std::printf("formatters_present=%d\n", formatters ? 1 : 0);
    std::printf("all_33_ro=%d\n", all33 ? 1 : 0);
    if (ok) {
        std::printf("wipe_policy=ok\n");
        return 0;
    }
    std::printf("wipe_policy=blocked\n");
    return 1;
}

// Run the media-preserving wiper only in a /tmp/ scratch directory.
// This deletes scratch contents except media, without touching /data or block devices.
int dryRunFactoryReset(const char* directory) {
    if (!directory || !*directory) {
        std::fprintf(stderr, "J706F: dry-run requires a directory\n");
        return 1;
    }
    char* resolved = realpath(directory, nullptr);
    if (!resolved) {
        std::fprintf(stderr, "J706F: dry-run directory unavailable\n");
        return 1;
    }
    const std::string root(resolved);
    std::free(resolved);
    if (root.size() <= 5 || root.compare(0, 5, "/tmp/") != 0) {
        std::fprintf(stderr, "J706F: dry-run only accepts paths under /tmp/\n");
        return 1;
    }
    std::string err;
    if (!j706f::wipeDirectoryPreservingMedia(root, &err)) {
        std::fprintf(stderr, "J706F: dry-run factory reset failed: %s\n",
                     err.c_str());
        return 1;
    }
    std::printf("dry_run_factory_reset=ok\n");
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::string(argv[1]) == "--check-policy") {
        return checkPolicy();
    }
    if (argc == 3 && std::string(argv[1]) == "--dry-run-factory-reset") {
        return dryRunFactoryReset(argv[2]);
    }
    std::fprintf(stderr,
                 "usage: j706f-wipe --check-policy | "
                 "--dry-run-factory-reset /tmp/<scratch-dir>\n"
                 "  Dry run deletes everything except media in the scratch directory "
                 "without touching /data or block devices.\n");
    return 2;
}
