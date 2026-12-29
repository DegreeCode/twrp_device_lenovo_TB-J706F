// Strictly read-only FBE key unwrap and keyring installer for Lenovo TB-J706F.
// Requires userdata BLKROSET=1, /data mounted read-only, and active ROW TEE HALs.
// Never writes to /data, /metadata, or any block device.
#include "SyntheticPassword.h"
#include "Keystore2.h"
#include "FbeKeyRemoval.h"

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
#include <sqlite3.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <dirent.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

using android::sp;
using android::base::unique_fd;
using android::hardware::hidl_string;
using android::hardware::hidl_vec;
using android::hardware::gatekeeper::V1_0::GatekeeperResponse;
using android::hardware::gatekeeper::V1_0::GatekeeperStatusCode;
using android::hardware::gatekeeper::V1_0::IGatekeeper;
using android::hardware::keymaster::V4_0::BlockMode;
using android::hardware::keymaster::V4_0::ErrorCode;
using android::hardware::keymaster::V4_0::HardwareAuthenticatorType;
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

static bool getHardwareServices(sp<IKeymasterDevice>& kmOut, sp<IGatekeeper>& gkOut) {
    char km40[PROPERTY_VALUE_MAX]{};
    char km41[PROPERTY_VALUE_MAX]{};
    char gk[PROPERTY_VALUE_MAX]{};
    property_get("init.svc.j706f-keymaster", km40, "");
    property_get("init.svc.j706f-keymaster-41", km41, "");
    property_get("init.svc.j706f-gatekeeper", gk, "");
    if (strcmp(km40, "running") != 0 && strcmp(km41, "running") != 0) return false;
    if (strcmp(gk, "running") != 0) return false;
    gkOut = IGatekeeper::tryGetService("default");
    kmOut = IKeymasterDevice::tryGetService("default");
    if (!gkOut || !kmOut || !gkOut->ping().isOk()) return false;
    bool hw = false;
    auto rc = kmOut->getHardwareInfo([&](SecurityLevel level, const hidl_string&, const hidl_string&) {
        hw = (level == SecurityLevel::TRUSTED_ENVIRONMENT || level == SecurityLevel::STRONGBOX);
    });
    return rc.isOk() && hw;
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

static void cleanseString(std::string& value) {
    if (!value.empty()) OPENSSL_cleanse(&value[0], value.size());
    value.clear();
}

static bool readFileWithErrno(const std::string& path, std::string& out,
                              int& errOut) {
    out.clear();
    errOut = 0;
    unique_fd fd(open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (!fd.ok()) {
        errOut = errno;
        return false;
    }
    char buf[4096];
    for (;;) {
        const ssize_t n = read(fd.get(), buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            errOut = errno;
            out.clear();
            return false;
        }
        if (n == 0) break;
        out.append(buf, static_cast<size_t>(n));
    }
    return true;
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

static bool keymasterAesGcmDecrypt(const sp<IKeymasterDevice>& km,
                                   const hidl_vec<uint8_t>& keyBlob,
                                   const std::vector<uint8_t>& appId,
                                   const uint8_t* nonce,
                                   const uint8_t* bodyAndMac,
                                   size_t bodyAndMacLen,
                                   const HardwareAuthToken& authToken,
                                   j706f::SecretBuf& plaintextOut) {
    std::vector<KeyParameter> params = {
        makeBlockMode(BlockMode::GCM),
        makePadding(PaddingMode::NONE),
        makeUint(Tag::MAC_LENGTH, kGcmMacBytes * 8),
        makeBytes(Tag::NONCE, nonce, kGcmNonceBytes),
    };
    if (!appId.empty()) {
        params.push_back(makeBytes(Tag::APPLICATION_ID, appId.data(), appId.size()));
    }

    VerificationToken emptyVerify{};
    ErrorCode err = ErrorCode::UNKNOWN_ERROR;
    uint64_t opHandle = 0;

    auto doBegin = [&](const hidl_vec<uint8_t>& blob) {
        err = ErrorCode::UNKNOWN_ERROR;
        opHandle = 0;
        auto rc = km->begin(KeyPurpose::DECRYPT, blob, params, authToken,
                            [&](ErrorCode e, const hidl_vec<KeyParameter>&, uint64_t h) {
                                err = e;
                                opHandle = h;
                            });
        return rc.isOk();
    };

    if (!doBegin(keyBlob)) return false;
    if (err == ErrorCode::KEY_REQUIRES_UPGRADE) {
        hidl_vec<uint8_t> upgraded;
        if (!upgradeKeyInRam(km, keyBlob, appId, upgraded) || !doBegin(upgraded)) {
            fprintf(stderr, "J706F: RAM key upgrade failed (%d)\n", static_cast<int>(err));
            return false;
        }
    }
    if (err != ErrorCode::OK) {
        fprintf(stderr, "J706F: keymaster begin failed (%d)\n", static_cast<int>(err));
        return false;
    }

    const uint8_t* ptr = bodyAndMac;
    size_t remaining = bodyAndMacLen;
    plaintextOut.clear();

    while (remaining > 0) {
        hidl_vec<uint8_t> chunk;
        chunk.setToExternal(const_cast<uint8_t*>(ptr), remaining);
        uint32_t consumed = 0;
        ErrorCode uerr = ErrorCode::UNKNOWN_ERROR;
        auto rc = km->update(opHandle, {}, chunk, authToken, emptyVerify,
                             [&](ErrorCode e, uint32_t c, const hidl_vec<KeyParameter>&,
                                 const hidl_vec<uint8_t>& out) {
                                 uerr = e;
                                 consumed = c;
                                 if (e == ErrorCode::OK && out.size() > 0) {
                                     plaintextOut.bytes.insert(plaintextOut.bytes.end(),
                                                               out.begin(), out.end());
                                 }
                             });
        if (!rc.isOk() || uerr != ErrorCode::OK || consumed == 0 || consumed > remaining) {
            km->abort(opHandle);
            plaintextOut.clear();
            fprintf(stderr, "J706F: keymaster update failed (%d)\n", static_cast<int>(uerr));
            return false;
        }
        ptr += consumed;
        remaining -= consumed;
    }

    ErrorCode ferr = ErrorCode::UNKNOWN_ERROR;
    auto frc = km->finish(opHandle, {}, {}, {}, authToken, emptyVerify,
                          [&](ErrorCode e, const hidl_vec<KeyParameter>&,
                              const hidl_vec<uint8_t>& out) {
                              ferr = e;
                              if (e == ErrorCode::OK && out.size() > 0) {
                                  plaintextOut.bytes.insert(plaintextOut.bytes.end(),
                                                            out.begin(), out.end());
                              }
                          });
    if (!frc.isOk() || ferr != ErrorCode::OK || plaintextOut.bytes.empty()) {
        if (!frc.isOk()) km->abort(opHandle);
        plaintextOut.clear();
        fprintf(stderr, "J706F: keymaster finish failed (%d)\n", static_cast<int>(ferr));
        return false;
    }
    return true;
}

static bool decryptKeyDir(const sp<IKeymasterDevice>& km,
                          const std::string& dir,
                          const uint8_t* secret,
                          size_t secretLen,
                          j706f::SecretBuf& plaintextOut) {
    std::string version, cipherStr, secdis, blobStr;
    if (!android::base::ReadFileToString(dir + "/version", &version) || version != "1") {
        cleanseString(cipherStr);
        cleanseString(secdis);
        cleanseString(blobStr);
        fprintf(stderr, "J706F: invalid version in %s\n", dir.c_str());
        return false;
    }
    if (!android::base::ReadFileToString(dir + "/encrypted_key", &cipherStr) ||
        cipherStr.size() <= kGcmNonceBytes + kGcmMacBytes) {
        cleanseString(cipherStr);
        cleanseString(secdis);
        cleanseString(blobStr);
        fprintf(stderr, "J706F: missing or malformed encrypted_key in %s\n", dir.c_str());
        return false;
    }

    j706f::SecretBuf appId;
    int secdisErr = 0;
    if (readFileWithErrno(dir + "/secdiscardable", secdis, secdisErr)) {
        appId.bytes = j706f::personalizedHash512(
            kHashPrefixSecdiscardable,
            reinterpret_cast<const uint8_t*>(secdis.data()), secdis.size());
        if (appId.bytes.size() != SHA512_DIGEST_LENGTH) {
            cleanseString(secdis);
            cleanseString(cipherStr);
            cleanseString(blobStr);
            fprintf(stderr, "J706F: secdiscardable hash failed for %s\n", dir.c_str());
            return false;
        }
    } else if (secdisErr != ENOENT) {
        cleanseString(secdis);
        cleanseString(cipherStr);
        cleanseString(blobStr);
        fprintf(stderr, "J706F: cannot read secdiscardable in %s\n", dir.c_str());
        return false;
    }
    cleanseString(secdis);
    if (secret && secretLen > 0) {
        appId.bytes.insert(appId.bytes.end(), secret, secret + secretLen);
        const bool ok =
            j706f::decryptWithoutKeymaster(appId.bytes, cipherStr, plaintextOut);
        if (!ok) {
            fprintf(stderr, "J706F: software AES-GCM unwrap failed for %s\n", dir.c_str());
        }
        cleanseString(blobStr);
        cleanseString(cipherStr);
        return ok;
    }

    if (!android::base::ReadFileToString(dir + "/keymaster_key_blob", &blobStr)) {
        cleanseString(blobStr);
        cleanseString(cipherStr);
        fprintf(stderr, "J706F: missing keymaster_key_blob in %s\n", dir.c_str());
        return false;
    }

    hidl_vec<uint8_t> keyBlob(blobStr.size());
    memcpy(keyBlob.data(), blobStr.data(), blobStr.size());
    HardwareAuthToken emptyAuth{};
    const bool ok = keymasterAesGcmDecrypt(
        km, keyBlob, appId.bytes,
        reinterpret_cast<const uint8_t*>(cipherStr.data()),
        reinterpret_cast<const uint8_t*>(cipherStr.data() + kGcmNonceBytes),
        cipherStr.size() - kGcmNonceBytes, emptyAuth, plaintextOut);
    cleanseString(blobStr);
    cleanseString(cipherStr);
    return ok;
}

static bool exportWrapped(const sp<IKeymasterDevice>& km,
                          const j706f::SecretBuf& kmWrappedBlob,
                          j706f::SecretBuf& ephemeralOut) {
    hidl_vec<uint8_t> blob(kmWrappedBlob.bytes.size());
    memcpy(blob.data(), kmWrappedBlob.bytes.data(), kmWrappedBlob.bytes.size());

    ErrorCode err = ErrorCode::UNKNOWN_ERROR;
    auto doExport = [&](const hidl_vec<uint8_t>& b) {
        err = ErrorCode::UNKNOWN_ERROR;
        auto rc = km->exportKey(KeyFormat::RAW, b, {}, {},
                                [&](ErrorCode e, const hidl_vec<uint8_t>& out) {
                                    err = e;
                                    if (e == ErrorCode::OK) {
                                        ephemeralOut.bytes.assign(out.begin(), out.end());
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
    if (err != ErrorCode::OK || ephemeralOut.bytes.empty()) {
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

    j706f::SecretBuf buf;
    buf.bytes.assign(sizeof(fscrypt_add_key_arg) + key.size(), 0);
    auto* arg = reinterpret_cast<fscrypt_add_key_arg*>(buf.bytes.data());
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

static bool evictKeyHex(const std::string& hex);

static bool unlockKeyDir(const sp<IKeymasterDevice>& km,
                         const ModeInfo& mode,
                         const std::string& label,
                         const std::string& dir,
                         const uint8_t* secret,
                         size_t secretLen,
                         const char* expectedRefPath = nullptr) {
    j706f::SecretBuf rawOrWrapped;
    if (!decryptKeyDir(km, dir, secret, secretLen, rawOrWrapped)) return false;

    j706f::SecretBuf finalKey;
    if (mode.wrapped) {
        if (!exportWrapped(km, rawOrWrapped, finalKey)) return false;
    } else {
        finalKey.bytes = rawOrWrapped.bytes;
    }

    std::vector<uint8_t> ref;
    if (!installFscryptKey(mode, finalKey.bytes, ref)) return false;

    if (expectedRefPath) {
        std::string expected;
        if (!android::base::ReadFileToString(expectedRefPath, &expected) ||
            expected.size() != ref.size() ||
            memcmp(expected.data(), ref.data(), ref.size()) != 0) {
            fprintf(stderr, "J706F: descriptor mismatch vs %s\n", expectedRefPath);
            (void)evictKeyHex(toHex(ref.data(), ref.size()));
            return false;
        }
    }
    printf("unlocked %s ref=%s key_bytes=%zu\n",
           label.c_str(), toHex(ref.data(), ref.size()).c_str(), finalKey.bytes.size());
    return true;
}

static bool evictKeyHex(const std::string& hex) {
    if (hex.size() != FSCRYPT_KEY_DESCRIPTOR_SIZE * 2 &&
        hex.size() != FSCRYPT_KEY_IDENTIFIER_SIZE * 2) {
        return false;
    }
    if (hex.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) return false;
    std::vector<uint8_t> bytes(hex.size() / 2);
    for (size_t i = 0; i < bytes.size(); ++i) {
        unsigned int v = 0;
        if (sscanf(hex.c_str() + i * 2, "%2x", &v) != 1) return false;
        bytes[i] = static_cast<uint8_t>(v);
    }
    unique_fd fd(open("/data", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!fd.ok()) return false;
    fscrypt_key_specifier spec{};
    if (bytes.size() == FSCRYPT_KEY_DESCRIPTOR_SIZE) {
        spec.type = FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR;
        memcpy(spec.u.descriptor, bytes.data(), FSCRYPT_KEY_DESCRIPTOR_SIZE);
    } else {
        spec.type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER;
        memcpy(spec.u.identifier, bytes.data(), FSCRYPT_KEY_IDENTIFIER_SIZE);
    }
    if (!j706f::evictAndVerify(fd, spec)) return false;
    puts("J706F: fscrypt key absent");
    return true;
}

// Success with an empty handle means the setting is absent or zero. A
// failed query or malformed value must not be treated as an unlocked user.
static bool querySpHandleFromDb(const char* path, int flags, std::string& hex) {
    sqlite3* db = nullptr;
    if (sqlite3_open_v2(path, &db, flags, nullptr) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return false;
    }
    sqlite3_stmt* stmt = nullptr;
    const char* sql = "SELECT value FROM locksettings WHERE name = 'sp-handle' AND user = 0";
    bool ok = false;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        const int rc = sqlite3_step(stmt);
        ok = rc == SQLITE_DONE;
        if (rc == SQLITE_ROW) {
            const char* text = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
            if (text) {
                char* end = nullptr;
                errno = 0;
                const auto value = std::strtoll(text, &end, 10);
                ok = errno == 0 && end != text && end == text + sqlite3_column_bytes(stmt, 0) &&
                     sqlite3_step(stmt) == SQLITE_DONE;
                if (ok && value != 0) {
                    char buf[32];
                    snprintf(buf, sizeof(buf), "%llx", static_cast<unsigned long long>(value));
                    hex = buf;
                }
            }
        }
        sqlite3_finalize(stmt);
    }
    sqlite3_close(db);
    return ok;
}

static bool readSpHandleFromDb(std::string& hex) {
    hex.clear();
    constexpr char path[] = "/data/system/locksettings.db";
    struct stat st{};
    if (stat(path, &st) != 0) return errno == ENOENT;
    // WAL-mode locksettings.db must be readable without creating sidecars on RO /data.
    constexpr int flags = SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX;
    if (querySpHandleFromDb("file:/data/system/locksettings.db?immutable=1",
                            flags | SQLITE_OPEN_URI, hex) && !hex.empty()) return true;
    return querySpHandleFromDb(path, flags, hex);
}

static bool readSpblobFile(const std::string& handleHex, const char* suffix, std::string& out) {
    const std::string base = "/data/system_de/0/spblob/";
    std::string padded = handleHex;
    while (padded.size() < 16) padded.insert(padded.begin(), '0');
    for (const std::string& candidate : {base + padded + suffix, base + handleHex + suffix}) {
        if (android::base::ReadFileToString(candidate, &out)) return true;
    }
    return false;
}

static bool findActiveHandle(std::string& handle) {
    if (!readSpHandleFromDb(handle)) return false;
    if (!handle.empty()) return true;
    DIR* dir = opendir("/data/system_de/0/spblob");
    if (!dir) return errno == ENOENT;
    bool empty = true;
    bool ok = true;
    for (;;) {
        errno = 0;
        auto* ent = readdir(dir);
        if (!ent) {
            ok = errno == 0;
            break;
        }
        const std::string name(ent->d_name);
        if (name == "." || name == "..") continue;
        empty = false;
        if (name.size() < 7 || name.compare(name.size() - 7, 7, ".spblob") != 0) continue;
        if (!handle.empty() || name.size() == 7) {
            ok = false;
            break;
        }
        handle = name.substr(0, name.size() - 7);
    }
    return closedir(dir) == 0 && ok && (empty || !handle.empty());
}

static bool reportLockType() {
    std::string handle;
    if (!findActiveHandle(handle)) {
        fprintf(stderr, "J706F: unreadable or ambiguous synthetic password metadata\n");
        return false;
    }
    if (handle.empty()) {
        puts("lock_type=none");
        return true;
    }
    std::string pwdRaw;
    j706f::PasswordData pwd;
    if (!readSpblobFile(handle, ".pwd", pwdRaw) || !j706f::parsePasswordData(pwdRaw, pwd)) {
        fprintf(stderr, "J706F: missing or invalid synthetic password .pwd metadata\n");
        return false;
    }
    printf("lock_type=%s\n", j706f::lockTypeName(pwd.passwordType));
    return true;
}

static bool readStdinCredential(std::string& out) {
    char buf[512]{};
    if (!fgets(buf, sizeof(buf), stdin)) return false;
    size_t len = strlen(buf);
    if (len >= sizeof(buf) - 1 && buf[len - 1] != '\n' && !feof(stdin)) {
        OPENSSL_cleanse(buf, sizeof(buf));
        return false;
    }
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) buf[--len] = '\0';
    out.assign(buf, len);
    OPENSSL_cleanse(buf, sizeof(buf));
    return !out.empty();
}

static bool unlockCeWithCredential(const sp<IKeymasterDevice>& km,
                                   const sp<IGatekeeper>& gk,
                                   const ModeInfo& mode,
                                   const std::string& credential) {
    std::string pwdRaw, secdisRaw, spblobRaw, ksFileRaw;
    std::vector<uint8_t> spKmBlob;
    hidl_vec<uint8_t> enrolledHandle, providedPwd, spKmVec;
    auto cleanseAll = [&]() {
        cleanseString(pwdRaw);
        cleanseString(secdisRaw);
        cleanseString(spblobRaw);
        cleanseString(ksFileRaw);
        if (!spKmBlob.empty()) {
            OPENSSL_cleanse(spKmBlob.data(), spKmBlob.size());
        }
        if (enrolledHandle.size() != 0) {
            OPENSSL_cleanse(enrolledHandle.data(), enrolledHandle.size());
        }
        if (providedPwd.size() != 0) {
            OPENSSL_cleanse(providedPwd.data(), providedPwd.size());
        }
        if (spKmVec.size() != 0) {
            OPENSSL_cleanse(spKmVec.data(), spKmVec.size());
        }
    };
    auto fail = [&](const char* message) {
        fprintf(stderr, "%s\n", message);
        cleanseAll();
        return false;
    };
    std::string handle;
    if (!findActiveHandle(handle) || handle.empty()) {
        return fail("J706F: no synthetic password handle found");
    }
    j706f::PasswordData pwd;
    j706f::SpblobEnvelope env;
    if (!readSpblobFile(handle, ".pwd", pwdRaw) || !j706f::parsePasswordData(pwdRaw, pwd) ||
        !readSpblobFile(handle, ".secdis", secdisRaw) ||
        !readSpblobFile(handle, ".spblob", spblobRaw) || !j706f::parseSpblobEnvelope(spblobRaw, env)) {
        return fail("J706F: incomplete or unsupported spblob set");
    }
    if (pwd.handle.empty()) {
        return fail("J706F: missing gatekeeper password handle");
    }

    j706f::SecretBuf pwToken;
    if (!j706f::derivePasswordToken(pwd, credential, pwToken)) {
        return fail("J706F: scrypt derivation failed");
    }

    j706f::SecretBuf gkToken;
    gkToken.bytes = j706f::personalizedHash512("user-gk-authentication",
                                               pwToken.bytes.data(), pwToken.bytes.size());
    if (gkToken.bytes.size() != SHA512_DIGEST_LENGTH) {
        return fail("J706F: gatekeeper token hash failed");
    }

    enrolledHandle.resize(pwd.handle.size());
    memcpy(enrolledHandle.data(), pwd.handle.data(), pwd.handle.size());
    providedPwd.resize(gkToken.bytes.size());
    memcpy(providedPwd.data(), gkToken.bytes.data(), gkToken.bytes.size());

    GatekeeperStatusCode gkStatus = GatekeeperStatusCode::ERROR_GENERAL_FAILURE;
    uint32_t retryTimeout = 0;
    j706f::SecretBuf authTokenRaw;
    auto gkRc = gk->verify(100000u /* fakeUid(0) */, 0 /* challenge */, enrolledHandle, providedPwd,
                           [&](const GatekeeperResponse& rsp) {
                               gkStatus = rsp.code;
                               retryTimeout = rsp.timeout;
                               if (rsp.code == GatekeeperStatusCode::STATUS_OK ||
                                   rsp.code == GatekeeperStatusCode::STATUS_REENROLL) {
                                   authTokenRaw.bytes.assign(rsp.data.begin(), rsp.data.end());
                               }
                           });
    if (!gkRc.isOk() ||
        (gkStatus != GatekeeperStatusCode::STATUS_OK && gkStatus != GatekeeperStatusCode::STATUS_REENROLL)) {
        fprintf(stderr, "J706F: gatekeeper rejected credential (code=%d timeout_ms=%u)\n",
                static_cast<int>(gkStatus), retryTimeout);
        cleanseAll();
        return false;
    }

    j706f::ParsedAuthToken parsedToken;
    if (!j706f::parseGatekeeperAuthToken(authTokenRaw.bytes.data(), authTokenRaw.bytes.size(), parsedToken)) {
        return fail("J706F: invalid gatekeeper auth token");
    }

    HardwareAuthToken kmAuthToken{};
    kmAuthToken.challenge = parsedToken.challenge;
    kmAuthToken.userId = parsedToken.userId;
    kmAuthToken.authenticatorId = parsedToken.authenticatorId;
    kmAuthToken.authenticatorType = static_cast<HardwareAuthenticatorType>(parsedToken.authenticatorType);
    kmAuthToken.timestamp = parsedToken.timestamp;
    kmAuthToken.mac.resize(32);
    memcpy(kmAuthToken.mac.data(), parsedToken.mac, 32);

    std::string padded = handle;
    while (padded.size() < 16) padded.insert(padded.begin(), '0');
    bool loadedKs = false;
    for (const char* prefix : {"1000_USRPKEY_synthetic_password_", "1000_USRSKEY_synthetic_password_"}) {
        for (const std::string& h : {handle, padded}) {
            const std::string path = std::string("/data/misc/keystore/user_0/") + prefix + h;
            if (android::base::ReadFileToString(path, &ksFileRaw)) {
                if (j706f::parseLegacyKeystoreBlob(ksFileRaw, spKmBlob)) {
                    loadedKs = true;
                    break;
                }
                cleanseString(ksFileRaw);
            }
        }
        if (loadedKs) break;
    }
    if (!loadedKs) {
        if (!j706f::loadKeystore2SyntheticBlob("/data/misc/keystore/persistent.sqlite", handle, spKmBlob)) {
            return fail("J706F: cannot load synthetic password keystore blob");
        }
    }

    spKmVec.resize(spKmBlob.size());
    memcpy(spKmVec.data(), spKmBlob.data(), spKmBlob.size());
    j706f::SecretBuf kmPlain;
    if (!keymasterAesGcmDecrypt(km, spKmVec, {}, env.iv.data(),
                                env.cipherAndTag.data(), env.cipherAndTag.size(),
                                kmAuthToken, kmPlain)) {
        return fail("J706F: keymaster failed to unwrap spblob");
    }

    j706f::SecretBuf secdisHash;
    secdisHash.bytes = j706f::personalizedHash512(
        "secdiscardable-transform",
        reinterpret_cast<const uint8_t*>(secdisRaw.data()), secdisRaw.size());
    if (secdisHash.bytes.size() != SHA512_DIGEST_LENGTH) {
        return fail("J706F: secdiscardable transform hash failed");
    }
    j706f::SecretBuf appId;
    appId.bytes.insert(appId.bytes.end(), pwToken.bytes.begin(), pwToken.bytes.end());
    appId.bytes.insert(appId.bytes.end(), secdisHash.bytes.begin(), secdisHash.bytes.end());

    j706f::SecretBuf secretKey;
    if (!j706f::decryptIntermediateGcm(appId.bytes, kmPlain.bytes, secretKey)) {
        return fail("J706F: intermediate synthetic password GCM verification failed");
    }

    j706f::SecretBuf ceSecret;
    if (!j706f::deriveCeSecret(env.version, secretKey.bytes, ceSecret)) {
        return fail("J706F: CE secret derivation failed");
    }

    const bool ok =
        unlockKeyDir(km, mode, "user0_ce", "/data/misc/vold/user_keys/ce/0/current",
                     ceSecret.bytes.data(), ceSecret.bytes.size());
    cleanseAll();
    return ok;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: j706f-decrypt --de | --lock-type | --ce-default | --ce-stdin | --evict-stdin | --evict <hex>\n");
        return 2;
    }
    if (!checkSafeReadOnlyData()) {
        fprintf(stderr, "J706F: /data read-only safety check failed\n");
        return 1;
    }
    if (argc == 2 && !strcmp(argv[1], "--evict-stdin")) {
        std::string ref;
        return readStdinCredential(ref) && evictKeyHex(ref) ? 0 : 1;
    }
    if (argc == 3 && !strcmp(argv[1], "--evict")) {
        return evictKeyHex(argv[2]) ? 0 : 1;
    }
    if (argc != 2) return 2;

    if (!strcmp(argv[1], "--lock-type")) {
        return reportLockType() ? 0 : 1;
    }

    ModeInfo mode;
    if (!parseMode(mode)) {
        fprintf(stderr, "J706F: cannot parse /data/unencrypted/mode\n");
        return 1;
    }
    printf("fbe_mode=%s version=%d wrappedkey=%d\n", mode.raw.c_str(), mode.version, mode.wrapped ? 1 : 0);

    sp<IKeymasterDevice> km;
    sp<IGatekeeper> gk;
    if (!getHardwareServices(km, gk)) {
        fprintf(stderr, "J706F: hardware auth services unavailable\n");
        return 1;
    }

    if (!strcmp(argv[1], "--de")) {
        if (!unlockKeyDir(km, mode, "system_de", "/data/unencrypted/key", nullptr, 0, "/data/unencrypted/ref"))
            return 1;
        if (!unlockKeyDir(km, mode, "user0_de", "/data/misc/vold/user_keys/de/0", nullptr, 0))
            return 1;
        return reportLockType() ? 0 : 1;
    }
    if (!strcmp(argv[1], "--ce-default")) {
        return unlockKeyDir(km, mode, "user0_ce", "/data/misc/vold/user_keys/ce/0/current", nullptr, 0) ? 0 : 1;
    }
    if (!strcmp(argv[1], "--ce-stdin")) {
        std::string credential;
        if (!readStdinCredential(credential)) {
            fprintf(stderr, "J706F: empty credential on stdin\n");
            return 1;
        }
        const bool ok = unlockCeWithCredential(km, gk, mode, credential);
        OPENSSL_cleanse(credential.data(), credential.size());
        return ok ? 0 : 1;
    }
    return 2;
}
