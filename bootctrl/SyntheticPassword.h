#pragma once
// Pure C++17 parsers and KDF helpers for Android 11 synthetic password unlock.
// No device or HIDL dependencies so every check can be unit-tested on the host.

#include <endian.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace j706f {

constexpr size_t kPasswordTokenSize = 32;
constexpr size_t kGcmNonceSize = 12;
constexpr size_t kGcmTagSize = 16;
constexpr size_t kAuthTokenWireSize = 69;

struct SecretBuf {
    std::vector<uint8_t> bytes;
    void clear() {
        if (!bytes.empty()) OPENSSL_cleanse(bytes.data(), bytes.size());
        bytes.clear();
    }
    ~SecretBuf() { clear(); }
};

struct PasswordData {
    int32_t passwordType = 0;
    uint8_t scryptLogN = 0;
    uint8_t scryptLogR = 0;
    uint8_t scryptLogP = 0;
    std::vector<uint8_t> salt;
    std::vector<uint8_t> handle;
};

struct SpblobEnvelope {
    uint8_t version = 0;
    std::vector<uint8_t> iv;
    std::vector<uint8_t> cipherAndTag;
};

struct ParsedAuthToken {
    uint64_t challenge = 0;
    uint64_t userId = 0;
    uint64_t authenticatorId = 0;
    uint32_t authenticatorType = 0;
    uint64_t timestamp = 0;
    uint8_t mac[32]{};
};

inline uint32_t readBe32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

inline const char* lockTypeName(int32_t pwdType) {
    switch (pwdType) {
        case -1: return "none";  // Android LockPatternUtils.CREDENTIAL_TYPE_NONE
        case 0: return "none";
        case 1: return "pattern";
        case 2: return "password";
        case 3: return "pin";
        case 4: return "password";
        default: return "default";
    }
}

inline bool parsePasswordData(const std::string& raw, PasswordData& out) {
    // 4B type + 3B scrypt (N,R,P) + 4B salt_len + salt + 4B handle_len + handle
    if (raw.size() < 15) return false;
    const auto* p = reinterpret_cast<const uint8_t*>(raw.data());
    PasswordData parsed{};
    parsed.passwordType = static_cast<int32_t>(readBe32(p));
    parsed.scryptLogN = p[4];
    parsed.scryptLogR = p[5];
    parsed.scryptLogP = p[6];
    if (parsed.scryptLogN == 0 || parsed.scryptLogN > 20 || parsed.scryptLogR > 10 || parsed.scryptLogP > 10)
        return false;
    const uint32_t saltLen = readBe32(p + 7);
    if (saltLen == 0 || saltLen > 256 || 11u + saltLen + 4u > raw.size()) return false;
    parsed.salt.assign(p + 11, p + 11 + saltLen);
    const size_t hOff = 11u + saltLen;
    const uint32_t handleLen = readBe32(p + hOff);
    if (handleLen > 4096 || hOff + 4u + handleLen != raw.size()) return false;
    parsed.handle.assign(p + hOff + 4u, p + hOff + 4u + handleLen);
    out = std::move(parsed);
    return true;
}

// Parse Android 11 legacy Keystore 1 flat key blob file (version 3, type 4 = KM_BLOB).
// Only accepts unencrypted blobs (synthetic password blobs carry CRITICAL_TO_DEVICE_ENCRYPTION).
inline bool parseLegacyKeystoreBlob(const std::string& raw, std::vector<uint8_t>& kmBlobOut) {
    constexpr size_t kHeaderSize = 40;  // 4 + 16 IV + 16 digest + 4 BE length
    if (raw.size() <= kHeaderSize) return false;
    const auto* p = reinterpret_cast<const uint8_t*>(raw.data());
    const uint8_t version = p[0];
    const uint8_t blobType = p[1];
    const uint8_t flags = p[2];
    if (version != 3 || blobType != 4) return false;
    if (flags & ((1u << 0) | (1u << 2))) return false;  // ENCRYPTED | SUPER_ENCRYPTED
    const uint32_t len = readBe32(p + 36);
    if (len == 0 || kHeaderSize + len > raw.size()) return false;
    kmBlobOut.assign(p + kHeaderSize, p + kHeaderSize + len);
    return true;
}

inline bool parseSpblobEnvelope(const std::string& raw, SpblobEnvelope& out) {
    // 1B version + 1B type (0=password-based) + 12B IV + ciphertext + 16B GCM tag
    if (raw.size() <= 2 + kGcmNonceSize + kGcmTagSize) return false;
    const auto* p = reinterpret_cast<const uint8_t*>(raw.data());
    if (p[0] < 1 || p[0] > 3 || p[1] != 0) return false;
    out.version = p[0];
    out.iv.assign(p + 2, p + 2 + kGcmNonceSize);
    out.cipherAndTag.assign(p + 2 + kGcmNonceSize, p + raw.size());
    return true;
}

inline bool parseGatekeeperAuthToken(const uint8_t* raw, size_t len, ParsedAuthToken& out) {
    if (!raw || len != kAuthTokenWireSize || raw[0] != 0) return false;
    memcpy(&out.challenge, raw + 1, 8);
    memcpy(&out.userId, raw + 9, 8);
    memcpy(&out.authenticatorId, raw + 17, 8);
    uint32_t authTypeBe = 0;
    uint64_t tsBe = 0;
    memcpy(&authTypeBe, raw + 25, 4);
    memcpy(&tsBe, raw + 29, 8);
    out.authenticatorType = be32toh(authTypeBe);
    out.timestamp = be64toh(tsBe);
    memcpy(out.mac, raw + 37, 32);
    return true;
}

inline std::vector<uint8_t> personalizedHash512(const char* prefix,
                                                const uint8_t* data,
                                                size_t len) {
    std::vector<uint8_t> pad(SHA512_CBLOCK, 0);
    const size_t plen = strlen(prefix);
    memcpy(pad.data(), prefix, plen < pad.size() ? plen : pad.size());
    std::vector<uint8_t> digest(SHA512_DIGEST_LENGTH, 0);
    unsigned int outLen = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return {};
    const bool ok = EVP_DigestInit_ex(ctx, EVP_sha512(), nullptr) == 1 &&
                    EVP_DigestUpdate(ctx, pad.data(), pad.size()) == 1 &&
                    EVP_DigestUpdate(ctx, data, len) == 1 &&
                    EVP_DigestFinal_ex(ctx, digest.data(), &outLen) == 1 &&
                    outLen == SHA512_DIGEST_LENGTH;
    EVP_MD_CTX_free(ctx);
    if (!ok) {
        OPENSSL_cleanse(digest.data(), digest.size());
        return {};
    }
    return digest;
}

inline bool personalizedHashSp800(const char* label,
                                  const char* context,
                                  const uint8_t* key,
                                  size_t keyLen,
                                  std::vector<uint8_t>& out) {
    uint8_t buf[512];
    const size_t lLen = strlen(label);
    const size_t cLen = strlen(context);
    if (4 + lLen + 1 + cLen + 4 + 4 > sizeof(buf)) return false;
    size_t pos = 0;
    auto putBe32 = [&](uint32_t v) {
        buf[pos++] = static_cast<uint8_t>(v >> 24);
        buf[pos++] = static_cast<uint8_t>(v >> 16);
        buf[pos++] = static_cast<uint8_t>(v >> 8);
        buf[pos++] = static_cast<uint8_t>(v);
    };
    putBe32(1);
    memcpy(buf + pos, label, lLen);
    pos += lLen;
    buf[pos++] = 0;
    memcpy(buf + pos, context, cLen);
    pos += cLen;
    putBe32(static_cast<uint32_t>(cLen * 8));
    putBe32(256);

    out.assign(SHA256_DIGEST_LENGTH, 0);
    unsigned int outLen = 0;
    if (!HMAC(EVP_sha256(), key, static_cast<int>(keyLen), buf, pos, out.data(), &outLen) ||
        outLen != SHA256_DIGEST_LENGTH) {
        out.clear();
        return false;
    }
    return true;
}

inline bool derivePasswordToken(const PasswordData& pwd,
                                const std::string& password,
                                SecretBuf& tokenOut) {
    tokenOut.bytes.assign(kPasswordTokenSize, 0);
    const uint64_t N = 1ULL << pwd.scryptLogN;
    const uint64_t r = 1ULL << pwd.scryptLogR;
    const uint64_t p = 1ULL << pwd.scryptLogP;
    constexpr uint64_t kMaxMem = 128ULL * 1024 * 1024;
    if (EVP_PBE_scrypt(password.data(), password.size(),
                       pwd.salt.data(), pwd.salt.size(),
                       N, r, p, kMaxMem,
                       tokenOut.bytes.data(), tokenOut.bytes.size()) != 1) {
        tokenOut.clear();
        return false;
    }
    return true;
}

// Decrypt intermediate AES-256-GCM layer (12B IV + ciphertext + 16B GCM tag) and verify tag.
inline bool decryptIntermediateGcm(const std::vector<uint8_t>& appId,
                                   const std::vector<uint8_t>& kmPlaintext,
                                   SecretBuf& secretKeyOut) {
    if (kmPlaintext.size() <= kGcmNonceSize + kGcmTagSize) return false;
    SecretBuf keyHash;
    keyHash.bytes = personalizedHash512("application-id", appId.data(), appId.size());
    if (keyHash.bytes.size() != SHA512_DIGEST_LENGTH) return false;
    const uint8_t* iv = kmPlaintext.data();
    const uint8_t* ct = kmPlaintext.data() + kGcmNonceSize;
    const size_t ctLen = kmPlaintext.size() - kGcmNonceSize - kGcmTagSize;
    const uint8_t* tag = ct + ctLen;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    secretKeyOut.bytes.assign(ctLen, 0);
    int outLen = 0, finalLen = 0;
    bool ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, keyHash.bytes.data(), iv) == 1 &&
              EVP_DecryptUpdate(ctx, secretKeyOut.bytes.data(), &outLen, ct, static_cast<int>(ctLen)) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, kGcmTagSize, const_cast<uint8_t*>(tag)) == 1 &&
              EVP_DecryptFinal_ex(ctx, secretKeyOut.bytes.data() + outLen, &finalLen) == 1 &&
              static_cast<size_t>(outLen + finalLen) == ctLen;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) secretKeyOut.clear();
    return ok;
}

inline bool deriveCeSecret(uint8_t spblobVersion,
                           const std::vector<uint8_t>& secretKey,
                           SecretBuf& ceSecretOut) {
    if (secretKey.empty()) return false;
    if (spblobVersion == 3) {
        return personalizedHashSp800(
            "fbe-key",
            "android-synthetic-password-personalization-context",
            secretKey.data(), secretKey.size(), ceSecretOut.bytes);
    }
    if (spblobVersion == 1 || spblobVersion == 2) {
        ceSecretOut.bytes = personalizedHash512("fbe-key", secretKey.data(), secretKey.size());
        if (ceSecretOut.bytes.size() != SHA512_DIGEST_LENGTH) {
            ceSecretOut.clear();
            return false;
        }
        return true;
    }
    return false;
}

// Decrypt vold KeyStorage encrypted_key when auth.secret is non-empty (no Keymaster blob).
inline bool decryptWithoutKeymaster(const std::vector<uint8_t>& appId,
                                    const std::string& ciphertext,
                                    SecretBuf& plaintextOut) {
    if (ciphertext.size() <= kGcmNonceSize + kGcmTagSize) return false;
    SecretBuf keyHash;
    keyHash.bytes = personalizedHash512(
        "Android key wrapping key generation SHA512", appId.data(), appId.size());
    if (keyHash.bytes.size() != SHA512_DIGEST_LENGTH) return false;
    const auto* iv = reinterpret_cast<const uint8_t*>(ciphertext.data());
    const auto* ct = iv + kGcmNonceSize;
    const size_t ctLen = ciphertext.size() - kGcmNonceSize - kGcmTagSize;
    const auto* tag = ct + ctLen;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    plaintextOut.bytes.assign(ctLen, 0);
    int outLen = 0, finalLen = 0;
    bool ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, keyHash.bytes.data(), iv) == 1 &&
              EVP_DecryptUpdate(ctx, plaintextOut.bytes.data(), &outLen, ct, static_cast<int>(ctLen)) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, kGcmTagSize, const_cast<uint8_t*>(tag)) == 1 &&
              EVP_DecryptFinal_ex(ctx, plaintextOut.bytes.data() + outLen, &finalLen) == 1 &&
              static_cast<size_t>(outLen + finalLen) == ctLen;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) plaintextOut.clear();
    return ok;
}

}  // namespace j706f
