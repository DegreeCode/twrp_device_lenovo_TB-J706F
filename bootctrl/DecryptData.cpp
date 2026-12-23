// Strictly read-only FBE key unwrap and keyring installer for Lenovo TB-J706F.
// Requires userdata BLKROSET=1, /data mounted read-only, and active ROW TEE HALs.
// Never writes to /data, /metadata, or any block device.
#include <android-base/file.h>
#include <android-base/unique_fd.h>
#include <android/hardware/gatekeeper/1.0/IGatekeeper.h>
#include <android/hardware/keymaster/4.0/IKeymasterDevice.h>
#include <cutils/properties.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/fscrypt.h>
#include <openssl/crypto.h>
#include <openssl/sha.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <dirent.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

using android::sp;
using android::base::unique_fd;
using android::hardware::hidl_vec;
using android::hardware::hidl_string;
using android::hardware::gatekeeper::V1_0::IGatekeeper;
using android::hardware::keymaster::V4_0::BlockMode;
using android::hardware::keymaster::V4_0::ErrorCode;
using android::hardware::keymaster::V4_0::HardwareAuthToken;
using android::hardware::keymaster::V4_0::IKeymasterDevice;
using android::hardware::keymaster::V4_0::KeyFormat;
using android::hardware::keymaster::V4_0::KeyParameter;
using android::hardware::keymaster::V4_0::KeyPurpose;
using android::hardware::keymaster::V4_0::PaddingMode;
using android::hardware::keymaster::V4_0::SecurityLevel;
using android::hardware::keymaster::V4_0::Tag;
using android::hardware::keymaster::V4_0::VerificationToken;

constexpr size_t kGcmNonceBytes = 12;
constexpr size_t kGcmMacBytes = 16;
constexpr char kHashPrefixSecdiscardable[] = "Android secdiscardable SHA512";

struct SecretVec {
    std::vector<uint8_t> data;
    ~SecretVec() {
        if (!data.empty()) OPENSSL_cleanse(data.data(), data.size());
    }
};

struct ModeInfo {
    int version = 0;
    bool wrapped = false;
    std::string raw;
};

static bool blockReadOnly(const char* name, dev_t* devOut = nullptr) {
    const std::string path = std::string("/dev/block/by-name/") + name;
    unique_fd fd(open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC));
    if (!fd.ok()) return false;
    struct stat st{};
    int ro = 0;
    if (fstat(fd, &st) || !S_ISBLK(st.st_mode) || ioctl(fd, BLKROGET, &ro) || ro != 1)
        return false;
    if (devOut) *devOut = st.st_rdev;
    return true;
}

static bool checkSafeReadOnlyData() {
    if (getuid() != 0) return false;
    char lab[PROPERTY_VALUE_MAX]{};
    property_get("ro.boot.j706f_lab", lab, "");
    if (lab[0] != '\0') return false;

    dev_t userdataDev = 0;
    if (!blockReadOnly("userdata", &userdataDev)) return false;
    for (const char* name : {"metadata", "persist", "ssd", "keystore"}) {
        if (!blockReadOnly(name)) return false;
    }

    unique_fd dir(open("/data", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    struct stat st{};
    struct statvfs vfs{};
    if (!dir.ok() || fstat(dir, &st) || st.st_dev != userdataDev ||
        fstatvfs(dir, &vfs) || !(vfs.f_flag & ST_RDONLY)) {
        return false;
    }
    return true;
}

static sp<IKeymasterDevice> getHardwareKeymaster() {
    for (const char* svc : {"init.svc.j706f-keymaster", "init.svc.j706f-gatekeeper"}) {
        char state[PROPERTY_VALUE_MAX]{};
        property_get(svc, state, "");
        if (strcmp(state, "running") != 0) return nullptr;
    }
    auto gate = IGatekeeper::tryGetService("default");
    auto km = IKeymasterDevice::tryGetService("default");
    if (!gate || !km || !gate->ping().isOk()) return nullptr;
    bool hw = false;
    auto rc = km->getHardwareInfo([&](SecurityLevel level, const hidl_string&, const hidl_string&) {
        hw = (level == SecurityLevel::TRUSTED_ENVIRONMENT || level == SecurityLevel::STRONGBOX);
    });
    return (rc.isOk() && hw) ? km : nullptr;
}

static bool parseMode(ModeInfo& out) {
    std::string text;
    if (!android::base::ReadFileToString("/data/unencrypted/mode", &text)) return false;
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.pop_back();
    out.raw = text;
    out.wrapped = text.find("wrappedkey_v0") != std::string::npos;
    if (text.find(":v2") != std::string::npos) {
        out.version = 2;
    } else if (text.find(":v1") != std::string::npos) {
        out.version = 1;
    } else {
        return false;
    }
    return true;
}

static std::vector<uint8_t> hashSecdiscardable(const std::string& bytes) {
    std::vector<uint8_t> prefix(SHA512_CBLOCK, 0);
    memcpy(prefix.data(), kHashPrefixSecdiscardable, strlen(kHashPrefixSecdiscardable));
    SHA512_CTX ctx;
    SHA512_Init(&ctx);
    SHA512_Update(&ctx, prefix.data(), prefix.size());
    SHA512_Update(&ctx, bytes.data(), bytes.size());
    std::vector<uint8_t> digest(SHA512_DIGEST_LENGTH);
    SHA512_Final(digest.data(), &ctx);
    return digest;
}

static KeyParameter makeBlockMode(BlockMode m) {
    KeyParameter p{};
    p.tag = Tag::BLOCK_MODE;
    p.f.blockMode = m;
    return p;
}

static KeyParameter makePadding(PaddingMode m) {
    KeyParameter p{};
    p.tag = Tag::PADDING;
    p.f.paddingMode = m;
    return p;
}

static KeyParameter makeUint(Tag tag, uint32_t v) {
    KeyParameter p{};
    p.tag = tag;
    p.f.integer = v;
    return p;
}

static KeyParameter makeBytes(Tag tag, const uint8_t* ptr, size_t len) {
    KeyParameter p{};
    p.tag = tag;
    p.blob.setToExternal(const_cast<uint8_t*>(ptr), len);
    return p;
}

static bool upgradeKeyInRam(const sp<IKeymasterDevice>& km,
                            const hidl_vec<uint8_t>& oldBlob,
                            const std::vector<uint8_t>& appId,
                            hidl_vec<uint8_t>& upgraded) {
    std::vector<KeyParameter> params;
    if (!appId.empty()) params.push_back(makeBytes(Tag::APPLICATION_ID, appId.data(), appId.size()));
    ErrorCode err = ErrorCode::UNKNOWN_ERROR;
    auto rc = km->upgradeKey(oldBlob, params, [&](ErrorCode e, const hidl_vec<uint8_t>& blob) {
        err = e;
        if (e == ErrorCode::OK) upgraded = blob;
    });
    return rc.isOk() && err == ErrorCode::OK && upgraded.size() > 0;
}

static bool decryptKeyDir(const sp<IKeymasterDevice>& km,
                          const std::string& dir,
                          const std::string& secret,
                          SecretVec& plaintextOut) {
    std::string version, blobStr, cipherStr;
    if (!android::base::ReadFileToString(dir + "/version", &version) || version != "1") {
        fprintf(stderr, "J706F: invalid version in %s\n", dir.c_str());
        return false;
    }
    if (!android::base::ReadFileToString(dir + "/keymaster_key_blob", &blobStr) ||
        !android::base::ReadFileToString(dir + "/encrypted_key", &cipherStr) ||
        cipherStr.size() <= kGcmNonceBytes + kGcmMacBytes) {
        fprintf(stderr, "J706F: missing or malformed key files in %s\n", dir.c_str());
        return false;
    }

    std::vector<uint8_t> appId;
    std::string secdis;
    if (android::base::ReadFileToString(dir + "/secdiscardable", &secdis)) {
        appId = hashSecdiscardable(secdis);
    }
    appId.insert(appId.end(), secret.begin(), secret.end());

    hidl_vec<uint8_t> keyBlob(blobStr.size());
    memcpy(keyBlob.data(), blobStr.data(), blobStr.size());

    std::vector<KeyParameter> params = {
        makeBlockMode(BlockMode::GCM),
        makePadding(PaddingMode::NONE),
        makeUint(Tag::MAC_LENGTH, kGcmMacBytes * 8),
        makeBytes(Tag::NONCE, reinterpret_cast<const uint8_t*>(cipherStr.data()), kGcmNonceBytes),
        makeBytes(Tag::APPLICATION_ID, appId.data(), appId.size()),
    };

    HardwareAuthToken emptyAuth{};
    VerificationToken emptyVerify{};
    ErrorCode err = ErrorCode::UNKNOWN_ERROR;
    uint64_t opHandle = 0;

    auto doBegin = [&](const hidl_vec<uint8_t>& blob) {
        err = ErrorCode::UNKNOWN_ERROR;
        opHandle = 0;
        auto rc = km->begin(KeyPurpose::DECRYPT, blob, params, emptyAuth,
                            [&](ErrorCode e, const hidl_vec<KeyParameter>&, uint64_t h) {
                                err = e;
                                opHandle = h;
                            });
        return rc.isOk();
    };

    if (!doBegin(keyBlob)) return false;
    if (err == ErrorCode::KEY_REQUIRES_UPGRADE) {
        fprintf(stderr, "J706F: upgrading keymaster blob in RAM for %s\n", dir.c_str());
        hidl_vec<uint8_t> upgraded;
        if (!upgradeKeyInRam(km, keyBlob, appId, upgraded) || !doBegin(upgraded)) {
            fprintf(stderr, "J706F: RAM key upgrade failed (%d)\n", static_cast<int>(err));
            return false;
        }
    }
    if (err != ErrorCode::OK) {
        fprintf(stderr, "J706F: keymaster begin failed (%d) for %s\n",
                static_cast<int>(err), dir.c_str());
        return false;
    }

    const uint8_t* bodyPtr = reinterpret_cast<const uint8_t*>(cipherStr.data() + kGcmNonceBytes);
    size_t remaining = cipherStr.size() - kGcmNonceBytes;
    plaintextOut.data.clear();

    while (remaining > 0) {
        hidl_vec<uint8_t> chunk;
        chunk.setToExternal(const_cast<uint8_t*>(bodyPtr), remaining);
        uint32_t consumed = 0;
        ErrorCode uerr = ErrorCode::UNKNOWN_ERROR;
        auto rc = km->update(opHandle, {}, chunk, emptyAuth, emptyVerify,
                             [&](ErrorCode e, uint32_t c, const hidl_vec<KeyParameter>&,
                                 const hidl_vec<uint8_t>& out) {
                                 uerr = e;
                                 consumed = c;
                                 if (e == ErrorCode::OK && out.size() > 0) {
                                     plaintextOut.data.insert(plaintextOut.data.end(),
                                                              out.begin(), out.end());
                                 }
                             });
        if (!rc.isOk() || uerr != ErrorCode::OK || consumed == 0 || consumed > remaining) {
            km->abort(opHandle);
            fprintf(stderr, "J706F: keymaster update failed (%d)\n", static_cast<int>(uerr));
            return false;
        }
        bodyPtr += consumed;
        remaining -= consumed;
    }

    ErrorCode ferr = ErrorCode::UNKNOWN_ERROR;
    auto frc = km->finish(opHandle, {}, {}, {}, emptyAuth, emptyVerify,
                          [&](ErrorCode e, const hidl_vec<KeyParameter>&,
                              const hidl_vec<uint8_t>& out) {
                              ferr = e;
                              if (e == ErrorCode::OK && out.size() > 0) {
                                  plaintextOut.data.insert(plaintextOut.data.end(),
                                                           out.begin(), out.end());
                              }
                          });
    if (!frc.isOk() || ferr != ErrorCode::OK || plaintextOut.data.empty()) {
        fprintf(stderr, "J706F: keymaster finish failed (%d)\n", static_cast<int>(ferr));
        return false;
    }
    return true;
}

static bool exportWrapped(const sp<IKeymasterDevice>& km,
                          const SecretVec& kmWrappedBlob,
                          SecretVec& ephemeralOut) {
    hidl_vec<uint8_t> blob(kmWrappedBlob.data.size());
    memcpy(blob.data(), kmWrappedBlob.data.data(), kmWrappedBlob.data.size());

    ErrorCode err = ErrorCode::UNKNOWN_ERROR;
    auto doExport = [&](const hidl_vec<uint8_t>& b) {
        err = ErrorCode::UNKNOWN_ERROR;
        auto rc = km->exportKey(KeyFormat::RAW, b, {}, {},
                                [&](ErrorCode e, const hidl_vec<uint8_t>& out) {
                                    err = e;
                                    if (e == ErrorCode::OK) {
                                        ephemeralOut.data.assign(out.begin(), out.end());
                                    }
                                });
        return rc.isOk();
    };
    if (!doExport(blob)) return false;
    if (err == ErrorCode::KEY_REQUIRES_UPGRADE) {
        hidl_vec<uint8_t> upgraded;
        if (!upgradeKeyInRam(km, blob, {}, upgraded) || !doExport(upgraded)) {
            fprintf(stderr, "J706F: exportKey RAM upgrade failed (%d)\n", static_cast<int>(err));
            return false;
        }
    }
    if (err != ErrorCode::OK || ephemeralOut.data.empty()) {
        fprintf(stderr, "J706F: exportKey failed (%d)\n", static_cast<int>(err));
        return false;
    }
    return true;
}

static std::vector<uint8_t> computeV1Descriptor(const std::vector<uint8_t>& key, bool wrapped) {
    const size_t len = wrapped ? key.size() / 2 : key.size();
    uint8_t h1[SHA512_DIGEST_LENGTH], h2[SHA512_DIGEST_LENGTH];
    SHA512(key.data(), len, h1);
    SHA512(h1, sizeof(h1), h2);
    OPENSSL_cleanse(h1, sizeof(h1));
    std::vector<uint8_t> desc(h2, h2 + FSCRYPT_KEY_DESCRIPTOR_SIZE);
    OPENSSL_cleanse(h2, sizeof(h2));
    return desc;
}

static std::string toHex(const uint8_t* ptr, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string s;
    s.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        s.push_back(kHex[ptr[i] >> 4]);
        s.push_back(kHex[ptr[i] & 0x0f]);
    }
    return s;
}

static bool installFscryptKey(const ModeInfo& mode,
                              const std::vector<uint8_t>& key,
                              std::vector<uint8_t>& refOut) {
    unique_fd fd(open("/data", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!fd.ok()) return false;

    SecretVec buf;
    buf.data.assign(sizeof(fscrypt_add_key_arg) + key.size(), 0);
    auto* arg = reinterpret_cast<fscrypt_add_key_arg*>(buf.data.data());
    if (mode.wrapped) arg->__flags |= __FSCRYPT_ADD_KEY_FLAG_HW_WRAPPED;
    arg->raw_size = key.size();
    memcpy(arg->raw, key.data(), key.size());

    if (mode.version == 1) {
        refOut = computeV1Descriptor(key, mode.wrapped);
        arg->key_spec.type = FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR;
        memcpy(arg->key_spec.u.descriptor, refOut.data(), FSCRYPT_KEY_DESCRIPTOR_SIZE);
    } else if (mode.version == 2) {
        arg->key_spec.type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER;
    } else {
        return false;
    }

    if (ioctl(fd, FS_IOC_ADD_ENCRYPTION_KEY, arg) != 0) {
        fprintf(stderr, "J706F: FS_IOC_ADD_ENCRYPTION_KEY failed: %s\n", strerror(errno));
        return false;
    }
    if (mode.version == 2) {
        refOut.assign(arg->key_spec.u.identifier,
                      arg->key_spec.u.identifier + FSCRYPT_KEY_IDENTIFIER_SIZE);
    }
    return true;
}

static bool unlockKeyDir(const sp<IKeymasterDevice>& km,
                         const ModeInfo& mode,
                         const std::string& label,
                         const std::string& dir,
                         const std::string& secret,
                         const char* expectedRefPath = nullptr) {
    SecretVec rawOrWrapped;
    if (!decryptKeyDir(km, dir, secret, rawOrWrapped)) return false;

    SecretVec finalKey;
    if (mode.wrapped) {
        if (!exportWrapped(km, rawOrWrapped, finalKey)) return false;
    } else {
        finalKey.data = rawOrWrapped.data;
    }

    std::vector<uint8_t> ref;
    if (!installFscryptKey(mode, finalKey.data, ref)) return false;

    if (expectedRefPath) {
        std::string expected;
        if (!android::base::ReadFileToString(expectedRefPath, &expected) ||
            expected.size() != ref.size() ||
            memcmp(expected.data(), ref.data(), ref.size()) != 0) {
            fprintf(stderr, "J706F: descriptor mismatch vs %s\n", expectedRefPath);
            return false;
        }
    }
    printf("unlocked %s ref=%s key_bytes=%zu\n",
           label.c_str(), toHex(ref.data(), ref.size()).c_str(), finalKey.data.size());
    return true;
}

static bool evictKeyHex(const std::string& hex) {
    if (hex.size() != FSCRYPT_KEY_DESCRIPTOR_SIZE * 2 &&
        hex.size() != FSCRYPT_KEY_IDENTIFIER_SIZE * 2) {
        return false;
    }
    std::vector<uint8_t> bytes(hex.size() / 2);
    for (size_t i = 0; i < bytes.size(); ++i) {
        unsigned int v = 0;
        if (sscanf(hex.c_str() + i * 2, "%2x", &v) != 1) return false;
        bytes[i] = static_cast<uint8_t>(v);
    }
    unique_fd fd(open("/data", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!fd.ok()) return false;
    fscrypt_remove_key_arg arg{};
    if (bytes.size() == FSCRYPT_KEY_DESCRIPTOR_SIZE) {
        arg.key_spec.type = FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR;
        memcpy(arg.key_spec.u.descriptor, bytes.data(), FSCRYPT_KEY_DESCRIPTOR_SIZE);
    } else {
        arg.key_spec.type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER;
        memcpy(arg.key_spec.u.identifier, bytes.data(), FSCRYPT_KEY_IDENTIFIER_SIZE);
    }
    if (ioctl(fd, FS_IOC_REMOVE_ENCRYPTION_KEY, &arg) != 0) {
        fprintf(stderr, "J706F: FS_IOC_REMOVE_ENCRYPTION_KEY failed: %s\n", strerror(errno));
        return false;
    }
    printf("evicted ref=%s status_flags=0x%x\n", hex.c_str(), arg.removal_status_flags);
    return true;
}

static void inspectSpblobSummary() {
    DIR* dir = opendir("/data/system_de/0/spblob");
    if (!dir) {
        printf("spblob_dir=unavailable\n");
        return;
    }
    printf("spblob_dir=readable\n");
    while (auto* ent = readdir(dir)) {
        if (ent->d_name[0] == '.') continue;
        printf("spblob_entry=%s\n", ent->d_name);
    }
    closedir(dir);
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: j706f-decrypt --de | --ce-default | --evict <hex>\n");
        return 2;
    }
    if (!checkSafeReadOnlyData()) {
        fprintf(stderr, "J706F: /data read-only safety check failed\n");
        return 1;
    }
    if (argc == 3 && !strcmp(argv[1], "--evict")) {
        return evictKeyHex(argv[2]) ? 0 : 1;
    }
    if (argc != 2) return 2;

    ModeInfo mode;
    if (!parseMode(mode)) {
        fprintf(stderr, "J706F: cannot parse /data/unencrypted/mode\n");
        return 1;
    }
    printf("fbe_mode=%s version=%d wrappedkey=%d\n", mode.raw.c_str(), mode.version, mode.wrapped ? 1 : 0);

    auto km = getHardwareKeymaster();
    if (!km) {
        fprintf(stderr, "J706F: hardware keymaster unavailable\n");
        return 1;
    }

    if (!strcmp(argv[1], "--de")) {
        if (!unlockKeyDir(km, mode, "system_de", "/data/unencrypted/key", "", "/data/unencrypted/ref"))
            return 1;
        if (!unlockKeyDir(km, mode, "user0_de", "/data/misc/vold/user_keys/de/0", ""))
            return 1;
        inspectSpblobSummary();
        return 0;
    }
    if (!strcmp(argv[1], "--ce-default")) {
        if (!unlockKeyDir(km, mode, "user0_ce", "/data/misc/vold/user_keys/ce/0/current", ""))
            return 1;
        return 0;
    }
    return 2;
}
