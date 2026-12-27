"""Host unit tests for Android 11 synthetic password parsers and KDFs."""

from pathlib import Path
import subprocess
import tempfile
import unittest

from test_helpers import compile_cpp


class SyntheticPasswordTest(unittest.TestCase):
    def test_parsers_and_crypto(self):
        harness = r"""
#include "SyntheticPassword.h"
#include <cassert>
#include <cstring>
#include <openssl/evp.h>
#include <string>
#include <vector>

// Observe the real cleanse while the vector still owns live elements.
static const std::vector<uint8_t>* watched = nullptr;
static bool cleansed = false;
extern "C" void __real_OPENSSL_cleanse(void*, size_t);
extern "C" void __wrap_OPENSSL_cleanse(void* data, size_t size) {
    __real_OPENSSL_cleanse(data, size);
    if (watched && data == watched->data()) {
        assert(size == 64 && watched->size() == size);
        for (uint8_t byte : *watched) assert(byte == 0);
        cleansed = true;
    }
}

static void appendBe32(std::string& s, uint32_t v) {
    s.push_back(char(v >> 24));
    s.push_back(char(v >> 16));
    s.push_back(char(v >> 8));
    s.push_back(char(v));
}

int main() {
    using namespace j706f;

    // 1. PasswordData parsing (valid + malformed)
    std::string pwdRaw;
    appendBe32(pwdRaw, 3);  // PIN
    pwdRaw.push_back(11);   // logN=11 (N=2048)
    pwdRaw.push_back(3);    // logR=3  (r=8)
    pwdRaw.push_back(0);    // logP=0  (p=1)
    appendBe32(pwdRaw, 16);
    pwdRaw.append(16, '\x42');
    appendBe32(pwdRaw, 8);
    pwdRaw.append(8, '\x77');
    PasswordData pwd;
    assert(parsePasswordData(pwdRaw, pwd));
    assert(pwd.passwordType == 3 && std::string(lockTypeName(pwd.passwordType)) == "pin");
    assert(std::string(lockTypeName(-1)) == "none");
    assert(std::string(lockTypeName(0)) == "none");
    assert(std::string(lockTypeName(1)) == "pattern");
    assert(std::string(lockTypeName(2)) == "password");
    assert(std::string(lockTypeName(4)) == "password");
    assert(std::string(lockTypeName(99)) == "default");
    assert(pwd.salt.size() == 16 && pwd.handle.size() == 8);
    assert(!parsePasswordData(pwdRaw.substr(0, pwdRaw.size() - 1), pwd));
    std::string badN = pwdRaw;
    badN[4] = 25;  // excessive scrypt N
    assert(!parsePasswordData(badN, pwd));

    // 2. scrypt token derivation
    SecretBuf pwToken;
    assert(derivePasswordToken(pwd, "1234", pwToken));
    assert(pwToken.bytes.size() == 32);

    // 3. Android 11 legacy Keystore 1 blob parsing
    std::string ks(40, '\0');
    ks[0] = 3;  // version 3
    ks[1] = 4;  // KM_BLOB
    ks[2] = 8;  // CRITICAL_TO_DEVICE_ENCRYPTION (unencrypted)
    ks[39] = 5; // BE length = 5
    ks.append("BLOB!");
    std::vector<uint8_t> kmBlob;
    assert(parseLegacyKeystoreBlob(ks, kmBlob));
    assert(kmBlob.size() == 5 && memcmp(kmBlob.data(), "BLOB!", 5) == 0);
    std::string ksEnc = ks;
    ksEnc[2] |= 4;  // SUPER_ENCRYPTED must fail
    assert(!parseLegacyKeystoreBlob(ksEnc, kmBlob));
    std::string ksBadVer = ks;
    ksBadVer[0] = 2;
    assert(!parseLegacyKeystoreBlob(ksBadVer, kmBlob));

    // 4. Spblob envelope parsing
    std::string sp;
    sp.push_back(3);  // version 3
    sp.push_back(0);  // password-based
    sp.append(12, '\x11');
    sp.append(24, '\x22');
    SpblobEnvelope env;
    assert(parseSpblobEnvelope(sp, env));
    assert(env.version == 3 && env.iv.size() == 12 && env.cipherAndTag.size() == 24);
    std::string badSp = sp;
    badSp[1] = 1;  // non-password-based
    assert(!parseSpblobEnvelope(badSp, env));

    // 5. Gatekeeper 69-byte hw_auth_token_t parsing
    uint8_t tok[69]{};
    tok[0] = 0;
    uint64_t chal = 0x1122334455667788ULL;
    memcpy(tok + 1, &chal, 8);
    tok[28] = 1;  // BE authenticatorType = 1 (PASSWORD)
    tok[36] = 42; // BE timestamp = 42
    memset(tok + 37, 0xAB, 32);
    ParsedAuthToken parsed;
    assert(parseGatekeeperAuthToken(tok, sizeof(tok), parsed));
    assert(parsed.challenge == chal && parsed.authenticatorType == 1 && parsed.timestamp == 42);
    assert(parsed.mac[0] == 0xAB && parsed.mac[31] == 0xAB);
    assert(!parseGatekeeperAuthToken(tok, 68, parsed));

    // 6. Intermediate AES-256-GCM decrypt + tamper rejection
    std::vector<uint8_t> appId(96, 0x33);
    auto keyHash = personalizedHash512("application-id", appId.data(), appId.size());
    uint8_t iv[12]{1,2,3,4,5,6,7,8,9,10,11,12};
    const uint8_t secretIn[32] = {9,8,7,6,5,4,3,2,1,0,1,2,3,4,5,6,7,8,9,0,1,2,3,4,5,6,7,8,9,0,1,2};
    std::vector<uint8_t> kmPlain(12 + 32 + 16, 0);
    memcpy(kmPlain.data(), iv, 12);
    EVP_CIPHER_CTX* ectx = EVP_CIPHER_CTX_new();
    int len = 0, flen = 0;
    assert(EVP_EncryptInit_ex(ectx, EVP_aes_256_gcm(), nullptr, keyHash.data(), iv) == 1);
    assert(EVP_EncryptUpdate(ectx, kmPlain.data() + 12, &len, secretIn, 32) == 1);
    assert(EVP_EncryptFinal_ex(ectx, kmPlain.data() + 12 + len, &flen) == 1);
    assert(EVP_CIPHER_CTX_ctrl(ectx, EVP_CTRL_GCM_GET_TAG, 16, kmPlain.data() + 12 + 32) == 1);
    EVP_CIPHER_CTX_free(ectx);

    SecretBuf secretOut;
    assert(decryptIntermediateGcm(appId, kmPlain, secretOut));
    assert(secretOut.bytes.size() == 32 && memcmp(secretOut.bytes.data(), secretIn, 32) == 0);
    kmPlain.back() ^= 0xFF;  // tamper GCM tag
    SecretBuf tamperedOut;
    assert(!decryptIntermediateGcm(appId, kmPlain, tamperedOut));
    assert(tamperedOut.bytes.empty());

    // 7. CE secret derivation (v2 SHA-512 & v3 SP800-108)
    SecretBuf ce2, ce3;
    assert(deriveCeSecret(2, secretOut.bytes, ce2) && ce2.bytes.size() == 64);
    assert(deriveCeSecret(3, secretOut.bytes, ce3) && ce3.bytes.size() == 32);

    // 8. Software KeyStorage decryptWithoutKeymaster round-trip + tamper rejection
    std::vector<uint8_t> ksAppId(96, 0x55);
    auto kwKey = personalizedHash512("Android key wrapping key generation SHA512",
                                     ksAppId.data(), ksAppId.size());
    std::string wrappedCt(12 + 32 + 16, '\0');
    memcpy(wrappedCt.data(), iv, 12);
    EVP_CIPHER_CTX* kctx = EVP_CIPHER_CTX_new();
    len = 0; flen = 0;
    assert(EVP_EncryptInit_ex(kctx, EVP_aes_256_gcm(), nullptr, kwKey.data(), iv) == 1);
    assert(EVP_EncryptUpdate(kctx, reinterpret_cast<uint8_t*>(wrappedCt.data()) + 12, &len, secretIn, 32) == 1);
    assert(EVP_EncryptFinal_ex(kctx, reinterpret_cast<uint8_t*>(wrappedCt.data()) + 12 + len, &flen) == 1);
    assert(EVP_CIPHER_CTX_ctrl(kctx, EVP_CTRL_GCM_GET_TAG, 16, reinterpret_cast<uint8_t*>(wrappedCt.data()) + 12 + 32) == 1);
    EVP_CIPHER_CTX_free(kctx);

    SecretBuf kwPlain, kwBad;
    assert(decryptWithoutKeymaster(ksAppId, wrappedCt, kwPlain));
    assert(kwPlain.bytes.size() == 32 && memcmp(kwPlain.bytes.data(), secretIn, 32) == 0);
    wrappedCt.back() ^= 0x01;
    assert(!decryptWithoutKeymaster(ksAppId, wrappedCt, kwBad));
    assert(kwBad.bytes.empty());

    // 9. SecretBuf::clear wipes the backing bytes before clearing the size.
    for (bool explicitClear : {true, false}) {
        cleansed = false;
        {
            SecretBuf wipe;
            wipe.bytes.assign(64, 0xA5);
            watched = &wipe.bytes;
            if (explicitClear) {
                wipe.clear();
                assert(cleansed && wipe.bytes.empty());
            }
        }
        watched = nullptr;
        assert(cleansed);
    }

    // 10. personalizedHash512 produces a full SHA-512 output.
    const auto digest = personalizedHash512("application-id", appId.data(), appId.size());
    assert(digest.size() == SHA512_DIGEST_LENGTH);
    assert(keyHash.size() == SHA512_DIGEST_LENGTH);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "sp_test"
            compile_cpp(harness, binary, libs=("-lcrypto", "-Wl,--wrap=OPENSSL_cleanse"))
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
