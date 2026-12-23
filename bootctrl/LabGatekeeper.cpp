// Self-contained platform Gatekeeper API round trip on synthetic enrollment.
// No IPC, real handles, hardware services, credentials or files are accepted.
#include <cutils/properties.h>
#include <gatekeeper/gatekeeper_messages.h>
#include <SoftGateKeeper.h>
#include <cstdio>
#include <cstring>

static gatekeeper::SizedBuffer copy(const uint8_t* bytes, uint32_t size) {
    auto* data = new uint8_t[size];
    memcpy(data, bytes, size);
    return {data, size};
}

static bool exercise(uint32_t uid, const char* sample) {
    gatekeeper::SoftGateKeeper test;
    const auto credential = [&]() {
        return copy(reinterpret_cast<const uint8_t*>(sample), strlen(sample));
    };
    gatekeeper::EnrollRequest enroll(uid, {}, credential(), {});
    gatekeeper::EnrollResponse enrolled;
    test.Enroll(enroll, &enrolled);
    if (enrolled.error != gatekeeper::ERROR_NONE || !enrolled.enrolled_password_handle.size())
        return false;
    auto& handle = enrolled.enrolled_password_handle;
    gatekeeper::VerifyRequest verify(uid, 1, copy(handle.Data<uint8_t>(), handle.size()), credential());
    gatekeeper::VerifyResponse verified;
    test.Verify(verify, &verified);
    return verified.error == gatekeeper::ERROR_NONE && verified.auth_token.size() > 0;
}

int main(int argc, char**) {
    char serial[PROPERTY_VALUE_MAX]{}, lab[PROPERTY_VALUE_MAX]{};
    property_get("ro.boot.serialno", serial, "");
    property_get("ro.boot.j706f_lab", lab, "");
    if (argc != 1 || strcmp(serial, "lab") || strcmp(lab, "1")) return 2;
    if (!exercise(1001, "285013") || !exercise(1002, "12589")) return 1;
    puts("PASS guest Gatekeeper synthetic PIN and pattern enrollment and verification");
    return 0;
}
