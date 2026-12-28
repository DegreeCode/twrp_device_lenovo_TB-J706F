// Inspect recovery prerequisites and release the verified read-only vendor mount.
#include "VendorUnmount.h"
#include <algorithm>
#include <android/hardware/gatekeeper/1.0/IGatekeeper.h>
#include <android/hardware/keymaster/4.0/IKeymasterDevice.h>
#include <android/binder_manager.h>
#include <android/hidl/manager/1.0/IServiceManager.h>
#include <cutils/properties.h>
#include <hidl/ServiceManagement.h>
#include <vector>
#include <fscrypt/fscrypt.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <dirent.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>

static bool protectedBlock(const char* name, dev_t& device) {
    const auto path = std::string("/dev/block/by-name/") + name;
    const int fd = open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st{};
    int ro = 0;
    const bool ok = !fstat(fd, &st) && S_ISBLK(st.st_mode) &&
                    !ioctl(fd, BLKROGET, &ro) && ro == 1;
    close(fd);
    if (!ok) return false;
    device = st.st_rdev;
    const auto holders = std::string("/sys/dev/block/") + std::to_string(major(device)) +
                         ":" + std::to_string(minor(device)) + "/holders";
    DIR* dir = opendir(holders.c_str());
    if (!dir) return false;
    errno = 0;
    while (auto* item = readdir(dir)) {
        if (strcmp(item->d_name, ".") && strcmp(item->d_name, "..")) {
            closedir(dir);
            return false;
        }
    }
    const bool clean = errno == 0;
    closedir(dir);
    return clean;
}

static bool isolated() {
    dev_t data, meta, persist;
    if (!protectedBlock("userdata", data) || !protectedBlock("metadata", meta) ||
        !protectedBlock("persist", persist) || data == meta || data == persist || meta == persist)
        return false;
    FILE* mounts = fopen("/proc/self/mountinfo", "r");
    if (!mounts) return false;
    char line[4096];
    bool clear = false;
    while (fgets(line, sizeof(line), mounts)) {
        char path[1024];
        unsigned int maj, min;
        if (!strchr(line, '\n') ||
            sscanf(line, "%*s %*s %u:%u %*s %1023s", &maj, &min, path) != 3 ||
            makedev(maj, min) == data || makedev(maj, min) == meta || makedev(maj, min) == persist ||
            !strcmp(path, "/data") || !strcmp(path, "/metadata") || !strcmp(path, "/persist")) {
            fclose(mounts);
            return false;
        }
        clear = true;
    }
    const bool ok = clear && !ferror(mounts);
    fclose(mounts);
    return ok;
}

// Passive discovery only. Do not wait for a missing HAL or send credentials.
static void reportServices() {
    using android::hardware::hidl_string;
    using android::hardware::hidl_vec;
    char state[PROPERTY_VALUE_MAX]{};
    property_get("init.svc.hwservicemanager", state, "");
    bool enumerated = false;
    std::vector<std::string> services;
    if (!strcmp(state, "running")) {
        auto manager = android::hardware::defaultServiceManager();
        if (manager) {
            auto result = manager->list([&](const hidl_vec<hidl_string>& names) {
                for (const auto& name : names) services.emplace_back(name.c_str());
            });
            enumerated = result.isOk();
        }
    }
    for (const char* name : {"android.hardware.keymaster@4.0::IKeymasterDevice/default",
                             "android.hardware.keymaster@4.1::IKeymasterDevice/default",
                             "android.hardware.gatekeeper@1.0::IGatekeeper/default"}) {
        bool found = std::find(services.begin(), services.end(), name) != services.end();
        printf("hidl %s %s\n", name, !enumerated ? "unknown" : found ? "registered" : "absent");
    }
    property_get("init.svc.servicemanager", state, "");
    for (const char* name : {"android.hardware.security.keymint.IKeyMintDevice/default",
                             "android.hardware.gatekeeper.IGatekeeper/default"}) {
        if (strcmp(state, "running")) {
            printf("aidl %s unknown\n", name);
            continue;
        }
        AIBinder* binder = AServiceManager_checkService(name);
        printf("aidl %s %s\n", name, binder ? "registered" : "absent");
        if (binder) AIBinder_decStrong(binder);
    }
}

// Query only the two already running ROW services. Never send a candidate
// credential, enroll a real user or accept a software keymaster on hardware.
static bool checkHardware() {
    using android::hardware::gatekeeper::V1_0::IGatekeeper;
    using android::hardware::keymaster::V4_0::IKeymasterDevice;
    using android::hardware::keymaster::V4_0::SecurityLevel;
    using android::hardware::hidl_string;
    char km40[PROPERTY_VALUE_MAX]{};
    char km41[PROPERTY_VALUE_MAX]{};
    char gatekeeper[PROPERTY_VALUE_MAX]{};
    property_get("init.svc.j706f-keymaster", km40, "");
    property_get("init.svc.j706f-keymaster-41", km41, "");
    property_get("init.svc.j706f-gatekeeper", gatekeeper, "");
    if (strcmp(km40, "running") != 0 && strcmp(km41, "running") != 0) return false;
    if (strcmp(gatekeeper, "running") != 0) return false;
    auto gate = IGatekeeper::tryGetService("default");
    auto km = IKeymasterDevice::tryGetService("default");
    if (!gate || !km || !gate->ping().isOk()) return false;
    bool secure = false;
    auto result = km->getHardwareInfo([&](SecurityLevel level, const hidl_string&, const hidl_string&) {
        secure = level == SecurityLevel::TRUSTED_ENVIRONMENT || level == SecurityLevel::STRONGBOX;
    });
    return result.isOk() && secure;
}

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    const bool hardware = !strcmp(argv[1], "--check-hardware");
    const bool release = !strcmp(argv[1], "--unmount-vendor");
    if (!hardware && !release && strcmp(argv[1], "--status")) return 2;
    if (!isolated()) {
        fprintf(stderr, "J706F: storage isolation check failed\n");
        return 1;
    }
    if (release) {
        char value[PROPERTY_VALUE_MAX]{};
        if (getuid() != 0 || property_get("ro.boot.j706f_lab", value, "")) return 1;
        property_get("init.svc.recovery", value, "");
        if (strcmp(value, "running")) return 1;
        property_get("ro.product.vendor.device", value, "");
        if (strcmp(value, "J706F")) return 1;
        property_get("ro.boot.slot_suffix", value, "");
        return j706f::vendor::unmountSlot(value) ? 0 : 1;
    }
    if (hardware) {
        const bool ready = checkHardware();
        printf("hardware_auth_services=%s\n", ready ? "ready" : "unavailable");
        puts("userdata_access=disabled");
        return ready ? 0 : 1;
    }
    android::fscrypt::EncryptionOptions policy;
    const bool parsed = android::fscrypt::ParseOptionsForApiLevel(
        30, "aes-256-xts:aes-256-cts:v2", &policy) && policy.version == 2;
    printf("fscrypt_v2_parser=%s\n", parsed ? "ready" : "unavailable");
    android::fscrypt::EncryptionOptions legacyPolicy;
    const bool legacyParsed = android::fscrypt::ParseOptionsForApiLevel(
        29, "aes-256-xts:aes-256-cts:v1", &legacyPolicy) && legacyPolicy.version == 1;
    printf("fscrypt_v1_parser=%s\n", legacyParsed ? "ready" : "unavailable");
    printf("kernel_ext4_encryption=%s\n",
           !access("/sys/fs/ext4/features/encryption", F_OK) ? "present" : "unknown");
    printf("kernel_f2fs_encryption=%s\n",
           !access("/sys/fs/f2fs/features/encryption", F_OK) ? "present" : "unknown");
    reportServices();
    puts("userdata_access=disabled");
    return parsed ? 0 : 1;
}
