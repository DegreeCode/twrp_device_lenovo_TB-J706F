"""Host tests for v1.1.0 features: OTA policy, Keystore 2.0, ZUI 14 / Keymaster 4.1, removable media and verifier invariants."""

from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import verify_source  # noqa: E402

MACRO_MOCK_PROP = (
    "#pragma once\n"
    "#define PROP_VALUE_MAX 92\n"
    'extern "C" int __system_property_get(const char* name, char* value);\n'
)


OTA_HARNESS = r"""
#include <algorithm>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <linux/fs.h>
#include <map>
#include <string>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

static std::map<std::string, std::string> props;
static std::map<std::string, dev_t> statAliases;
static std::map<std::string, dev_t> rdevOverride;
static std::map<std::string, std::string> rdevAliasPath;
static std::map<std::string, dev_t> pathRdev;
static std::map<int, std::string> fdPath;
static std::map<int, int> roState;
static std::vector<std::string> openPaths;
static std::vector<int> openFlagsSeen;
static std::vector<std::string> closedPaths;
static std::vector<int> setArgs;
static dev_t baseRdev = 1000;
static int nextFd = 300;
static std::string failOpenPath;
static std::string regularPath;
static std::string failSetPath;
static std::string failSetZeroPath;
static std::string failGetPath;
static std::string unlockedReadbackPath;

struct IoctlCall {
    int fd;
    std::string path;
    unsigned long request;
    int arg;
};
static std::vector<IoctlCall> ioctlCalls;

extern "C" int __system_property_get(const char* name, char* value) {
    auto it = props.find(name);
    const std::string v = it == props.end() ? std::string() : it->second;
    std::memcpy(value, v.c_str(), v.size() + 1);
    return static_cast<int>(v.size());
}

static int fake_open(const char* path, int flags, ...) {
    openPaths.push_back(path);
    openFlagsSeen.push_back(flags);
    if (path == failOpenPath) {
        errno = ENOENT;
        return -1;
    }
    const int fd = nextFd++;
    fdPath[fd] = path;
    return fd;
}

static int fake_fstat(int fd, struct stat* st) {
    std::memset(st, 0, sizeof(*st));
    auto it = fdPath.find(fd);
    assert(it != fdPath.end());
    const std::string& path = it->second;
    if (path == regularPath) st->st_mode = S_IFREG;
    else st->st_mode = S_IFBLK;
    dev_t rdev = 0;
    auto oi = rdevOverride.find(path);
    if (oi != rdevOverride.end()) {
        rdev = oi->second;
    } else {
        auto ai = rdevAliasPath.find(path);
        if (ai != rdevAliasPath.end()) {
            auto& src = pathRdev[ai->second];
            if (!src) src = baseRdev++;
            rdev = src;
        } else {
            auto& own = pathRdev[path];
            if (!own) own = baseRdev++;
            rdev = own;
        }
    }
    st->st_rdev = rdev;
    st->st_size = 4096;
    return 0;
}

static int fake_stat(const char* path, struct stat* st) {
    std::memset(st, 0, sizeof(*st));
    auto it = statAliases.find(path);
    if (it == statAliases.end()) return -1;
    st->st_mode = S_IFBLK;
    st->st_rdev = it->second;
    return 0;
}

static int fake_ioctl(int fd, unsigned long request, int* arg) {
    auto it = fdPath.find(fd);
    assert(it != fdPath.end());
    const std::string path = it->second;
    if (request == BLKROSET) {
        assert(arg);
        const int value = *arg;
        ioctlCalls.push_back({fd, path, request, value});
        setArgs.push_back(value);
        if (path == failSetPath) return -1;
        if (path == failSetZeroPath && value == 0) return -1;
        roState[fd] = value;
        return 0;
    }
    assert(request == BLKROGET);
    assert(arg);
    ioctlCalls.push_back({fd, path, request, 0});
    if (path == failGetPath) return -1;
    int value = roState[fd];
    if (path == unlockedReadbackPath) value = 1;
    *arg = value;
    return 0;
}

static int fake_close(int fd) {
    auto it = fdPath.find(fd);
    assert(it != fdPath.end());
    closedPaths.push_back(it->second);
    return 0;
}

#define open fake_open
#define fstat fake_fstat
#define stat(...) fake_stat(__VA_ARGS__)
#define ioctl fake_ioctl
#define close fake_close

#include "OtaPolicy.h"

static void resetProps() {
    props.clear();
    props["ro.product.vendor.device"] = "J706F";
    props["ro.boot.slot_suffix"] = "_a";
}

static void resetMocks() {
    statAliases.clear();
    rdevOverride.clear();
    rdevAliasPath.clear();
    pathRdev.clear();
    fdPath.clear();
    roState.clear();
    openPaths.clear();
    openFlagsSeen.clear();
    closedPaths.clear();
    setArgs.clear();
    ioctlCalls.clear();
    baseRdev = 1000;
    nextFd = 300;
    failOpenPath.clear();
    regularPath.clear();
    failSetPath.clear();
    failSetZeroPath.clear();
    failGetPath.clear();
    unlockedReadbackPath.clear();
}

static void putVarint(std::string& out, uint64_t value) {
    do {
        uint8_t b = static_cast<uint8_t>(value & 0x7f);
        value >>= 7;
        if (value) b |= 0x80;
        out.push_back(static_cast<char>(b));
    } while (value);
}

static std::string tagBytes(uint64_t field, uint64_t wire) {
    std::string out;
    putVarint(out, (field << 3) | wire);
    return out;
}

static std::string fieldVarint(uint64_t field, uint64_t value) {
    std::string out = tagBytes(field, 0);
    putVarint(out, value);
    return out;
}

static std::string fieldBytes(uint64_t field, const std::string& data) {
    std::string out = tagBytes(field, 2);
    putVarint(out, data.size());
    out += data;
    return out;
}

static std::string fieldFixed64(uint64_t field, uint64_t value) {
    std::string out = tagBytes(field, 1);
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<char>((value >> (8 * i)) & 0xff));
    return out;
}

static std::string fieldFixed32(uint64_t field, uint32_t value) {
    std::string out = tagBytes(field, 5);
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<char>((value >> (8 * i)) & 0xff));
    return out;
}

static std::string partitionUpdate(const std::string& name,
                                   bool extraFields = false) {
    std::string out = fieldBytes(1, name);
    if (extraFields) {
        out += fieldVarint(2, 42);
        out += fieldFixed32(3, 0x12345678U);
        out += fieldBytes(9, "payload-data");
        out += fieldFixed64(10, 0x1122334455667788ULL);
    }
    return out;
}

static std::string manifest(const std::vector<std::string>& names) {
    std::string out = fieldVarint(3, 4096);
    out += fieldFixed64(4, 0x0102030405060708ULL);
    out += fieldFixed32(5, 0x0a0b0c0dU);
    out += fieldBytes(6, "unknown");
    for (const std::string& name : names) {
        out += fieldBytes(13, partitionUpdate(name, true));
    }
    return out;
}

static bool parseVec(const std::string& bytes, std::vector<std::string>& out) {
    return j706f::parseCrAuManifestPartitions(
        reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size(), out);
}

static int targetIoctlCount(const std::string& path) {
    int count = 0;
    for (const auto& call : ioctlCalls) {
        if (call.path == path) ++count;
    }
    return count;
}

int main() {
    using namespace j706f;
    resetProps();
    resetMocks();

    // Partition allowlists.
    for (const char* name : {"boot", "recovery", "dtbo", "vbmeta",
                             "vbmeta_system", "system", "system_ext",
                             "vendor", "product"}) {
        assert(isAllowedOtaPartition(name));
    }
    for (const char* name : {"xbl", "abl", "modem", "persist", "ssd", "keystore",
                             "userdata", "metadata", "misc", "frp", "boot_a",
                             "super", "", "system/evil"}) {
        assert(!isAllowedOtaPartition(name));
    }
    for (const char* name : {"system", "system_ext", "product", "vendor"}) {
        assert(isLogicalOtaPartition(name));
    }
    for (const char* name : {"boot", "recovery", "dtbo", "vbmeta", "vbmeta_system"}) {
        assert(!isLogicalOtaPartition(name));
    }
    assert(targetInactiveSlotSuffix("_a") == "_b");
    assert(targetInactiveSlotSuffix("_b") == "_a");
    assert(targetInactiveSlotSuffix("").empty());
    assert(targetInactiveSlotSuffix("_c").empty());

    // Strict protobuf manifest scanner.
    std::vector<std::string> names;
    assert(parseVec(manifest({"system", "vendor", "boot"}), names));
    assert((names == std::vector<std::string>{"system", "vendor", "boot"}));
    names.clear();
    assert(!parseVec("", names) && names.empty());
    assert(!parseVec(fieldVarint(3, 4096), names));  // no partitions
    assert(!parseVec(manifest({"xbl"}), names));
    assert(!parseVec(manifest({"abl"}), names));
    assert(!parseVec(manifest({"persist"}), names));
    assert(!parseVec(manifest({"ssd"}), names));
    assert(!parseVec(manifest({"userdata"}), names));
    assert(!parseVec(manifest({"misc"}), names));
    assert(!parseVec(fieldBytes(13, fieldBytes(1, "")), names));
    assert(!parseVec(fieldBytes(13, fieldBytes(1, "Boot")), names));
    assert(!parseVec(fieldBytes(13, fieldBytes(1, "boot-a")), names));
    assert(!parseVec(fieldBytes(13, fieldBytes(1, "boot/a")), names));
    assert(!parseVec(fieldBytes(13, fieldVarint(2, 7)), names));
    assert(!parseVec(fieldBytes(13, fieldVarint(1, 7)), names));
    assert(!parseVec(manifest({"boot"}) + fieldBytes(13, partitionUpdate("boot")), names));
    assert(!parseVec(fieldVarint(13, 1), names));  // wrong wire type for field 13
    assert(!parseVec(manifest({"boot"}) + std::string(1, static_cast<char>((14 << 3) | 3)), names));
    assert(!parseVec(manifest({"boot"}) + std::string(1, static_cast<char>((14 << 3) | 4)), names));
    assert(!parseVec(manifest({"boot"}) + std::string(1, static_cast<char>((14 << 3) | 6)), names));
    assert(!parseVec(manifest({"boot"}) + std::string(1, static_cast<char>((14 << 3) | 7)), names));
    assert(!parseVec(std::string(1, static_cast<char>(0x80)), names));  // truncated varint
    assert(!parseVec(std::string(10, static_cast<char>(0xff)) + std::string(1, '\x02'), names));
    assert(!parseVec(tagBytes(13, 2) + std::string(1, '\x0a') + std::string(1, 'b'), names));
    {
        std::string huge = tagBytes(13, 2);
        putVarint(huge, 0xffffffffULL);
        huge += "short";
        assert(!parseVec(huge, names));
    }
    {
        std::string inner = fieldBytes(1, "boot");
        inner += std::string(1, static_cast<char>((9 << 3) | 2));
        putVarint(inner, 50);
        assert(!parseVec(fieldBytes(13, inner), names));
    }
    {
        std::string bad64 = tagBytes(14, 1) + "short";
        assert(!parseVec(manifest({"boot"}) + bad64, names));
        std::string bad32 = tagBytes(14, 5) + "abc";
        assert(!parseVec(manifest({"boot"}) + bad32, names));
    }
    assert(!parseCrAuManifestPartitions(nullptr, 10, names));

    // Unlock device list deduplication and validation.
    assert((otaUnlockDeviceList("_a", {"boot", "system", "vendor"}) ==
            std::vector<std::string>{"/dev/block/by-name/super",
                                     "/dev/block/by-name/boot_b"}));
    assert((otaUnlockDeviceList("_b", {"recovery", "product"}) ==
            std::vector<std::string>{"/dev/block/by-name/super",
                                     "/dev/block/by-name/recovery_a"}));
    assert((otaUnlockDeviceList("_a", {"boot", "boot", "dtbo"}) ==
            std::vector<std::string>{"/dev/block/by-name/boot_b",
                                     "/dev/block/by-name/dtbo_b"}));
    assert(otaUnlockDeviceList("_c", {"boot"}).empty());
    assert(otaUnlockDeviceList("", {"boot"}).empty());
    assert(otaUnlockDeviceList("_a", {}).empty());
    for (const char* bad : {"xbl", "persist", "ssd", "userdata", "misc", "boot_a"}) {
        assert(otaUnlockDeviceList("_a", {"boot", bad}).empty());
    }

    // Successful scoped unlock of inactive boot + super only.
    resetProps();
    resetMocks();
    {
        ScopedOtaSlotUnlock guard;
        assert(guard.unlock({"boot", "system"}));
        const std::vector<std::string> expectedOpens = {
            "/dev/block/by-name/boot_a", "/dev/block/by-name/recovery_a",
            "/dev/block/by-name/dtbo_a", "/dev/block/by-name/vbmeta_a",
            "/dev/block/by-name/vbmeta_system_a", "/dev/block/by-name/super",
            "/dev/block/by-name/boot_b",
        };
        assert((openPaths == expectedOpens));
        for (int flags : openFlagsSeen) assert(flags == (O_RDONLY | O_CLOEXEC));
        assert((closedPaths == std::vector<std::string>{
            "/dev/block/by-name/boot_a", "/dev/block/by-name/recovery_a",
            "/dev/block/by-name/dtbo_a", "/dev/block/by-name/vbmeta_a",
            "/dev/block/by-name/vbmeta_system_a"}));
        assert((setArgs == std::vector<int>{0, 0}));
        assert(targetIoctlCount("/dev/block/by-name/super") == 2);
        assert(targetIoctlCount("/dev/block/by-name/boot_b") == 2);
        assert(targetIoctlCount("/dev/block/by-name/boot_a") == 0);
        // Already unlocked state is refused without opening more devices.
        const size_t opensBefore = openPaths.size();
        assert(!guard.unlock({"boot"}));
        assert(openPaths.size() == opensBefore);
        assert(guard.relock());
        assert(setArgs == std::vector<int>({0, 0, 1, 1}));
        assert(closedPaths.size() == 7);
        assert(!guard.relock());
    }
    // Destructor relocks.
    resetMocks();
    {
        ScopedOtaSlotUnlock guard;
        assert(guard.unlock({"recovery"}));
        // recovery is physical, no super.
        assert(targetIoctlCount("/dev/block/by-name/recovery_b") == 2);
        assert(targetIoctlCount("/dev/block/by-name/super") == 0);
    }
    assert(closedPaths.size() == 6);
    assert(setArgs == std::vector<int>({0, 1}));

    // Inactive mapping for slot B.
    resetProps();
    props["ro.boot.slot_suffix"] = "_b";
    resetMocks();
    {
        ScopedOtaSlotUnlock guard;
        assert(guard.unlock({"boot", "vendor"}));
        assert(openPaths.back() == "/dev/block/by-name/boot_a");
        assert(targetIoctlCount("/dev/block/by-name/super") == 2);
        assert(targetIoctlCount("/dev/block/by-name/boot_a") == 2);
        assert(guard.relock());
    }

    // Refusals before opening any device.
    resetProps();
    resetMocks();
    for (const char* bad : {"persist", "ssd", "keystore", "userdata",
                            "metadata", "misc", "xbl", "boot_a"}) {
        ScopedOtaSlotUnlock guard;
        assert(!guard.unlock({bad}));
        assert(openPaths.empty());
    }
    {
        ScopedOtaSlotUnlock guard;
        assert(!guard.unlock({}));
        assert(openPaths.empty());
    }
    props["ro.boot.serialno"] = "lab";
    props["ro.boot.j706f_lab"] = "1";
    {
        ScopedOtaSlotUnlock guard;
        assert(!guard.unlock({"boot"}));
        assert(openPaths.empty());
    }
    resetProps();
    props["ro.product.vendor.device"] = "OTHER";
    {
        ScopedOtaSlotUnlock guard;
        assert(!guard.unlock({"boot"}));
        assert(openPaths.empty());
    }
    resetProps();
    props["ro.boot.slot_suffix"] = "_c";
    {
        ScopedOtaSlotUnlock guard;
        assert(!guard.unlock({"boot"}));
        assert(openPaths.empty());
    }

    // Active-slot alias rdev is rejected and rolled back.
    resetProps();
    resetMocks();
    rdevAliasPath["/dev/block/by-name/super"] = "/dev/block/by-name/boot_a";
    {
        ScopedOtaSlotUnlock guard;
        assert(!guard.unlock({"system"}));
        assert(fdPath.size() == 6);  // active fds closed, target fd closed by rollback
        assert(closedPaths.size() == 6);
        assert(setArgs == std::vector<int>{1});
        assert(targetIoctlCount("/dev/block/by-name/super") == 2);
    }
    // Protected partition alias rdev is rejected.
    resetMocks();
    rdevOverride["/dev/block/by-name/super"] = 777;
    statAliases["/dev/block/by-name/persist"] = 777;
    {
        ScopedOtaSlotUnlock guard;
        assert(!guard.unlock({"system"}));
        assert(targetIoctlCount("/dev/block/by-name/super") == 2);
        assert(targetIoctlCount("/dev/block/by-name/persist") == 0);
    }
    // Duplicate target rdev is rejected.
    resetMocks();
    rdevOverride["/dev/block/by-name/super"] = 800;
    rdevOverride["/dev/block/by-name/boot_b"] = 800;
    {
        ScopedOtaSlotUnlock guard;
        assert(!guard.unlock({"boot", "system"}));
        assert(setArgs == std::vector<int>({0, 1, 1}));
        assert(targetIoctlCount("/dev/block/by-name/super") == 4);
        assert(targetIoctlCount("/dev/block/by-name/boot_b") == 2);
        assert(closedPaths.size() == 7);
    }

    // Partial failures roll back every opened fd immediately.
    resetMocks();
    failOpenPath = "/dev/block/by-name/boot_b";
    {
        ScopedOtaSlotUnlock guard;
        assert(!guard.unlock({"boot", "system"}));
        assert(setArgs == std::vector<int>({0, 1}));
        assert(targetIoctlCount("/dev/block/by-name/super") == 4);
        assert(closedPaths.size() == 6);
        assert(fdPath.size() == 6);
    }
    resetMocks();
    regularPath = "/dev/block/by-name/boot_b";
    {
        ScopedOtaSlotUnlock guard;
        assert(!guard.unlock({"boot", "system"}));
        assert(setArgs == std::vector<int>({0, 1, 1}));
        assert(closedPaths.size() == 7);
        assert(fdPath.size() == 7);
    }
    resetMocks();
    failSetZeroPath = "/dev/block/by-name/boot_b";
    {
        ScopedOtaSlotUnlock guard;
        assert(!guard.unlock({"boot", "system"}));
        assert(setArgs == std::vector<int>({0, 0, 1, 1}));
        assert(closedPaths.size() == 7);
    }
    resetMocks();
    failGetPath = "/dev/block/by-name/boot_b";
    {
        ScopedOtaSlotUnlock guard;
        assert(!guard.unlock({"boot", "system"}));
        assert(closedPaths.size() == 7);
        assert(targetIoctlCount("/dev/block/by-name/super") >= 4);
    }
    resetMocks();
    unlockedReadbackPath = "/dev/block/by-name/boot_b";
    {
        ScopedOtaSlotUnlock guard;
        assert(!guard.unlock({"boot", "system"}));
        assert(closedPaths.size() == 7);
    }

    // Relock failure still closes all descriptors and reports false.
    resetProps();
    resetMocks();
    {
        ScopedOtaSlotUnlock guard;
        assert(guard.unlock({"system"}));
        failSetPath = "/dev/block/by-name/super";
        assert(!guard.relock());
        assert(closedPaths.size() == 6);
        assert(fdPath.size() == 6);
        assert(!guard.relock());
    }
    // Active-slot collection failure fails before unlocking targets.
    resetMocks();
    failOpenPath = "/dev/block/by-name/vbmeta_system_a";
    {
        ScopedOtaSlotUnlock guard;
        assert(!guard.unlock({"system"}));
        assert(setArgs.empty());
        assert(closedPaths.size() == 4);
    }
    return 0;
}
"""


KEYSTORE2_HARNESS = r"""
#include "Keystore2.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <sqlite3.h>
#include <vector>

struct Entry {
    long long keyId;
    long long blobId;
};

static void check(bool condition, const char* label) {
    if (!condition) {
        std::fprintf(stderr, "FAIL: %s\n", label);
        std::exit(1);
    }
}

static bool exists(const std::string& path) {
    struct stat st {};
    return stat(path.c_str(), &st) == 0;
}

static bool execSql(sqlite3* db, const char* sql) {
    char* err = nullptr;
    const int rc = sqlite3_exec(db, sql, nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        std::fprintf(stderr, "SQL FAIL: %s: %s\n", sql, err ? err : "?");
        sqlite3_free(err);
        return false;
    }
    return true;
}

static void createSchema(sqlite3* db, bool metadata) {
    check(execSql(db,
        "CREATE TABLE keyentry (id INTEGER PRIMARY KEY AUTOINCREMENT, alias TEXT, "
        "domain INTEGER, namespace INTEGER, state INTEGER);"), "create keyentry");
    check(execSql(db,
        "CREATE TABLE blobentry (id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "keyentryid INTEGER, subcomponent_type INTEGER, blob BLOB);"), "create blobentry");
    if (metadata) {
        check(execSql(db,
            "CREATE TABLE blobmetadata (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "blobentryid INTEGER, tag INTEGER, data BLOB);"), "create blobmetadata");
    }
}

static sqlite3* openDb(const std::string& path, bool wal, bool schema,
                       bool metadata = false) {
    unlink(path.c_str());
    unlink((path + "-wal").c_str());
    unlink((path + "-shm").c_str());
    sqlite3* db = nullptr;
    check(sqlite3_open(path.c_str(), &db) == SQLITE_OK, "sqlite open");
    if (wal) check(execSql(db, "PRAGMA journal_mode=WAL;"), "wal mode");
    if (schema) createSchema(db, metadata);
    return db;
}

static Entry insertEntry(sqlite3* db, const std::string& alias, int domain,
                         int ns, int state, bool nullState,
                         const std::string& blob, int subcomponent = 0,
                         bool blobAlias = false) {
    sqlite3_stmt* stmt = nullptr;
    check(sqlite3_prepare_v2(db,
        "INSERT INTO keyentry(alias,domain,namespace,state) VALUES(?,?,?,?)",
        -1, &stmt, nullptr) == SQLITE_OK, "prepare keyentry");
    if (blobAlias) {
        check(sqlite3_bind_blob(stmt, 1, alias.data(),
                                static_cast<int>(alias.size()),
                                SQLITE_TRANSIENT) == SQLITE_OK, "bind blob alias");
    } else {
        check(sqlite3_bind_text(stmt, 1, alias.c_str(), -1, SQLITE_TRANSIENT) == SQLITE_OK, "bind alias");
    }
    check(sqlite3_bind_int(stmt, 2, domain) == SQLITE_OK, "bind domain");
    check(sqlite3_bind_int(stmt, 3, ns) == SQLITE_OK, "bind namespace");
    if (nullState) check(sqlite3_bind_null(stmt, 4) == SQLITE_OK, "bind null state");
    else check(sqlite3_bind_int(stmt, 4, state) == SQLITE_OK, "bind state");
    check(sqlite3_step(stmt) == SQLITE_DONE, "insert keyentry");
    sqlite3_finalize(stmt);
    const long long keyId = sqlite3_last_insert_rowid(db);

    check(sqlite3_prepare_v2(db,
        "INSERT INTO blobentry(keyentryid,subcomponent_type,blob) VALUES(?,?,?)",
        -1, &stmt, nullptr) == SQLITE_OK, "prepare blobentry");
    check(sqlite3_bind_int64(stmt, 1, keyId) == SQLITE_OK, "bind keyid");
    check(sqlite3_bind_int(stmt, 2, subcomponent) == SQLITE_OK, "bind subcomponent");
    check(sqlite3_bind_blob(stmt, 3, blob.data(), static_cast<int>(blob.size()),
                            SQLITE_TRANSIENT) == SQLITE_OK, "bind blob");
    check(sqlite3_step(stmt) == SQLITE_DONE, "insert blobentry");
    sqlite3_finalize(stmt);
    const long long blobId = sqlite3_last_insert_rowid(db);
    return {keyId, blobId};
}

static void insertMetadata(sqlite3* db, long long blobId, int tag,
                           const char* dataSql) {
    const std::string sql =
        "INSERT INTO blobmetadata(blobentryid,tag,data) VALUES(" +
        std::to_string(blobId) + "," + std::to_string(tag) + "," + dataSql + ")";
    check(execSql(db, sql.c_str()), "insert metadata");
}

static std::vector<uint8_t> bytes(std::initializer_list<int> values) {
    std::vector<uint8_t> out;
    for (int v : values) out.push_back(static_cast<uint8_t>(v));
    return out;
}

int main(int argc, char** argv) {
    assert(argc == 2);
    const std::string base = argv[1];
    using namespace j706f;
    std::vector<uint8_t> out;

    // Plain alias, read-only immutable URI.
    {
        const std::string dbPath = base + "/normal.sqlite";
        sqlite3* db = openDb(dbPath, false, true);
        insertEntry(db, "synthetic_password_1234abcdef", 0, 1000, 1, false,
                    std::string("\x01\x02\x03\x04", 4));
        check(sqlite3_close(db) == SQLITE_OK, "close normal");
        out = {9, 9};
        check(loadKeystore2SyntheticBlob(dbPath, "1234abcdef", out), "load plain");
        check((out == bytes({1, 2, 3, 4})), "plain bytes");
        check(!exists(dbPath + "-wal") && !exists(dbPath + "-shm"), "no wal/shm");
        // Failure clears output.
        out = {7};
        check(!loadKeystore2SyntheticBlob(dbPath, "deadbeef", out), "missing handle");
        check(out.empty(), "clear on missing");
    }

    // 16-char zero padded alias, newer plain vs padded ordering.
    {
        const std::string dbPath = base + "/padded.sqlite";
        sqlite3* db = openDb(dbPath, false, true);
        insertEntry(db, "synthetic_password_000000000000abcd", 0, 1000, 1, false,
                    std::string("\x05\x06", 2));
        check(sqlite3_close(db) == SQLITE_OK, "close padded");
        check(loadKeystore2SyntheticBlob(dbPath, "abcd", out), "load padded");
        check((out == bytes({5, 6})), "padded bytes");
        sqlite3* db2 = nullptr;
        check(sqlite3_open(dbPath.c_str(), &db2) == SQLITE_OK, "reopen padded");
        const Entry e = insertEntry(db2, "synthetic_password_abcd", 0, 1000, 1,
                                    false, std::string("\x07\x08", 2));
        (void)e;
        check(sqlite3_close(db2) == SQLITE_OK, "close padded2");
        check(loadKeystore2SyntheticBlob(dbPath, "abcd", out), "load plain latest");
        check((out == bytes({7, 8})), "newest key id wins");
    }

    // WAL-mode DB is read with ?immutable=1 and no WAL/SHM sidecars are created.
    {
        const std::string dbPath = base + "/wal.sqlite";
        sqlite3* db = openDb(dbPath, true, true);
        insertEntry(db, "synthetic_password_cafe", 0, 1000, 1, false,
                    std::string("\xaa\xbb", 2));
        check(sqlite3_close(db) == SQLITE_OK, "close wal");
        unlink((dbPath + "-wal").c_str());
        unlink((dbPath + "-shm").c_str());
        char header[20]{};
        std::ifstream in(dbPath, std::ios::binary);
        in.read(header, sizeof(header));
        check(in.gcount() == 20, "wal header read");
        check(static_cast<unsigned char>(header[18]) == 2 &&
              static_cast<unsigned char>(header[19]) == 2, "wal mode persisted");
        check(loadKeystore2SyntheticBlob(dbPath, "cafe", out), "load wal");
        check((out == bytes({0xaa, 0xbb})), "wal bytes");
        check(!exists(dbPath + "-wal") && !exists(dbPath + "-shm"),
              "immutable created no sidecars");
    }

    // EncryptedBy tag=0 is rejected with non-null or NULL data (KM key id).
    {
        const std::string dbPath = base + "/meta_bad.sqlite";
        sqlite3* db = openDb(dbPath, false, true, true);
        const Entry e = insertEntry(db, "synthetic_password_aaaa", 0, 1000, 1,
                                    false, std::string("\x11\x22", 2));
        insertMetadata(db, e.blobId, 0, "X'01'");
        check(sqlite3_close(db) == SQLITE_OK, "close meta bad");
        out = {1};
        check(!loadKeystore2SyntheticBlob(dbPath, "aaaa", out), "encryptedby data rejected");
        check(out.empty(), "encryptedby clears output");
    }
    {
        const std::string dbPath = base + "/meta_bad_null.sqlite";
        sqlite3* db = openDb(dbPath, false, true, true);
        const Entry e = insertEntry(db, "synthetic_password_abab", 0, 1000, 1,
                                    false, std::string("\x12\x34", 2));
        insertMetadata(db, e.blobId, 0, "NULL");
        check(sqlite3_close(db) == SQLITE_OK, "close meta bad null");
        out = {2};
        check(!loadKeystore2SyntheticBlob(dbPath, "abab", out), "encryptedby NULL rejected");
        check(out.empty(), "encryptedby NULL clears output");
    }
    // Other metadata tags (e.g. tag=4 KmUuid) are allowed.
    {
        const std::string dbPath = base + "/meta_ok.sqlite";
        sqlite3* db = openDb(dbPath, false, true, true);
        const Entry e = insertEntry(db, "synthetic_password_bbbb", 0, 1000, 1,
                                    false, std::string("\x33\x44", 2));
        insertMetadata(db, e.blobId, 4, "X'01'");
        check(sqlite3_close(db) == SQLITE_OK, "close meta ok");
        check(loadKeystore2SyntheticBlob(dbPath, "bbbb", out), "kmuuid metadata allowed");
        check((out == bytes({0x33, 0x44})), "metadata ok bytes");
    }

    // AOSP KeyLifeCycle::Live is state=1; 0 (Existing), 2 (Unreferenced) and NULL are ignored.
    {
        const std::string dbPath = base + "/state.sqlite";
        sqlite3* db = openDb(dbPath, false, true);
        insertEntry(db, "synthetic_password_dead", 0, 1000, 1, false,
                    std::string("\x01", 1));
        insertEntry(db, "synthetic_password_dead", 0, 1000, 0, false,
                    std::string("\x02", 1));
        insertEntry(db, "synthetic_password_dead", 0, 1000, 2, false,
                    std::string("\x03", 1));
        insertEntry(db, "synthetic_password_dead", 0, 1000, 1, true,
                    std::string("\x04", 1));
        check(sqlite3_close(db) == SQLITE_OK, "close state");
        check(loadKeystore2SyntheticBlob(dbPath, "dead", out), "live selected");
        check((out == bytes({1})), "live state=1 row selected");

        const std::string existingOnly = base + "/existing.sqlite";
        db = openDb(existingOnly, false, true);
        insertEntry(db, "synthetic_password_ffff", 0, 1000, 0, false,
                    std::string("\x09", 1));
        check(sqlite3_close(db) == SQLITE_OK, "close existing");
        check(!loadKeystore2SyntheticBlob(existingOnly, "ffff", out), "existing state=0 rejected");

        const std::string unreferencedOnly = base + "/unreferenced.sqlite";
        db = openDb(unreferencedOnly, false, true);
        insertEntry(db, "synthetic_password_eeee", 0, 1000, 2, false,
                    std::string("\x08", 1));
        check(sqlite3_close(db) == SQLITE_OK, "close unreferenced");
        check(!loadKeystore2SyntheticBlob(unreferencedOnly, "eeee", out), "unreferenced state=2 rejected");

        const std::string nullState = base + "/nullstate.sqlite";
        db = openDb(nullState, false, true);
        insertEntry(db, "synthetic_password_1212", 0, 1000, 1, true,
                    std::string("\x0a\x0b", 2));
        check(sqlite3_close(db) == SQLITE_OK, "close nullstate");
        check(!loadKeystore2SyntheticBlob(nullState, "1212", out), "null state rejected");
    }

    // Wrong domain/namespace/subcomponent/empty blob and newest blobentry selected.
    {
        const std::string dbPath = base + "/filters.sqlite";
        sqlite3* db = openDb(dbPath, false, true);
        insertEntry(db, "synthetic_password_1111", 1, 1000, 1, false,
                    std::string("\x01", 1));
        insertEntry(db, "synthetic_password_2222", 0, 999, 1, false,
                    std::string("\x01", 1));
        insertEntry(db, "synthetic_password_3333", 0, 1000, 1, false,
                    std::string("\x01", 1), 1);
        insertEntry(db, "synthetic_password_3334", 0, 1000, 1, false,
                    std::string("\x01", 1), 2);
        insertEntry(db, "synthetic_password_4444", 0, 1000, 1, false,
                    std::string());
        insertEntry(db, "synthetic_password_5555", 0, 1000, 1, false,
                    std::string("\x10", 1));
        insertEntry(db, "synthetic_password_5555", 0, 1000, 1, false,
                    std::string("\x20", 1));
        sqlite3_stmt* stmt = nullptr;
        check(sqlite3_prepare_v2(db,
            "INSERT INTO blobentry(keyentryid,subcomponent_type,blob) "
            "SELECT id,0,X'30' FROM keyentry WHERE alias='synthetic_password_5555' "
            "ORDER BY id DESC LIMIT 1", -1, &stmt, nullptr) == SQLITE_OK, "prepare extra blob");
        check(sqlite3_step(stmt) == SQLITE_DONE, "insert extra blob");
        sqlite3_finalize(stmt);
        check(sqlite3_close(db) == SQLITE_OK, "close filters");
        check(!loadKeystore2SyntheticBlob(dbPath, "1111", out), "domain filtered");
        check(!loadKeystore2SyntheticBlob(dbPath, "2222", out), "namespace filtered");
        check(!loadKeystore2SyntheticBlob(dbPath, "3333", out), "subcomponent cert=1 rejected");
        check(!loadKeystore2SyntheticBlob(dbPath, "3334", out), "subcomponent 2 rejected");
        check(!loadKeystore2SyntheticBlob(dbPath, "4444", out), "empty blob rejected");
        check(loadKeystore2SyntheticBlob(dbPath, "5555", out), "multiple blobs");
        check((out == bytes({0x30})), "newest blobentry selected");
    }
    // BLOB-stored alias is matched through CAST(? AS BLOB).
    {
        const std::string dbPath = base + "/blobalias.sqlite";
        sqlite3* db = openDb(dbPath, false, true);
        insertEntry(db, "synthetic_password_beef", 0, 1000, 1, false,
                    std::string("\x55\x66", 2), 0, true);
        check(sqlite3_close(db) == SQLITE_OK, "close blobalias");
        check(loadKeystore2SyntheticBlob(dbPath, "beef", out), "blob alias matched");
        check((out == bytes({0x55, 0x66})), "blob alias bytes");
    }

    // Missing DB/tables and injection rejection.
    {
        check(!loadKeystore2SyntheticBlob(base + "/missing.sqlite", "abcd", out),
              "missing db");
        check(!loadKeystore2SyntheticBlob("", "abcd", out), "empty path");
        const std::string normal = base + "/normal.sqlite";
        check(!loadKeystore2SyntheticBlob(normal + "?foo=bar", "1234abcdef", out),
              "query injection rejected");
        check(!loadKeystore2SyntheticBlob(normal + "#frag", "1234abcdef", out),
              "fragment injection rejected");
        check(!loadKeystore2SyntheticBlob(normal + "%20", "1234abcdef", out),
              "percent injection rejected");
        check(!loadKeystore2SyntheticBlob(normal, "", out), "empty handle");
        const std::string emptyDb = base + "/empty.sqlite";
        sqlite3* db = openDb(emptyDb, false, false);
        check(sqlite3_close(db) == SQLITE_OK, "close empty");
        check(!loadKeystore2SyntheticBlob(emptyDb, "abcd", out), "missing tables");
    }
    return 0;
}
"""


ZUI_ETC = "etc"
F2FS_INLINE = (
    "/dev/block/by-name/userdata /data f2fs "
    "noatime,nosuid,nodev,discard,inlinecrypt "
    "latemount,wait,check,formattable,fileencryption=ice,wrappedkey\n"
)
F2FS_METADATA = F2FS_INLINE.replace(
    "fileencryption=ice,wrappedkey",
    "fileencryption=ice,wrappedkey,metadata_encryption=aes-256-xts",
)


def arm64_elf():
    header = (
        b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8 +
        struct.pack("<HHI", 2, 0xB7, 1)
    )
    return header + b"\x00" * (64 - len(header))


ELF_OK = arm64_elf()


def hidl_manifest(km_version, aidl=False):
    if aidl:
        return """<manifest version="1.0" type="device">
  <hal format="aidl">
    <name>android.hardware.security.keymint</name>
    <version>1</version>
    <fqname>IKeyMintDevice/default</fqname>
  </hal>
  <hal format="hidl">
    <name>android.hardware.gatekeeper</name>
    <version>1.0</version>
  </hal>
</manifest>
"""
    return f"""<manifest version="1.0" type="device">
  <hal format="hidl">
    <name>android.hardware.keymaster</name>
    <transport>hwbinder</transport>
    <version>{km_version}</version>
    <interface><name>IKeymasterDevice</name><instance>default</instance></interface>
  </hal>
  <hal format="hidl">
    <name>android.hardware.gatekeeper</name>
    <transport>hwbinder</transport>
    <version>1.0</version>
    <interface><name>IGatekeeper</name><instance>default</instance></interface>
  </hal>
</manifest>
"""


def make_vendor(base, name, props, km_version="4.1", aidl=False,
                fstab=F2FS_INLINE):
    root = base / name
    (root / "etc" / "vintf").mkdir(parents=True, exist_ok=True)
    (root / "build.prop").write_text(
        "".join(f"{k}={v}\n" for k, v in props.items()))
    (root / "etc" / "fstab.default").write_text(fstab)
    (root / "etc" / "vintf" / "manifest.xml").write_text(
        hidl_manifest(km_version, aidl))
    binaries = [
        "bin/qseecomd",
        "bin/hw/vendor.qti.hardware.qseecom@1.0-service",
        "bin/hw/android.hardware.gatekeeper@1.0-service-qti",
    ]
    if not aidl:
        binaries.append(
            f"bin/hw/android.hardware.keymaster@{km_version}-service-qti")
    for rel in binaries:
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(ELF_OK)
    return root


def make_props(**overrides):
    props = {
        "ro.product.vendor.device": "J706F",
        "ro.vendor.build.type": "user",
        "ro.vendor.build.version.sdk": "30",
        "ro.vendor.build.version.release": "11",
        "ro.vendor.build.version.incremental": "14.0.280_230626",
        "ro.vendor.build.fingerprint":
            "Lenovo/LenovoTB-J706F_PRC/J706F:12/SP1A.210812.016/"
            "14.0.280_230626:user/release-keys",
        "ro.vendor.config.zui.devicetype": "PAD",
        "ro.vendor.build.security_patch": "2023-06-26",
    }
    props.update(overrides)
    return props


ZUI14_HARNESS = r"""
#include "RomProfile.h"
#include <cstdio>
#include <cstdlib>
#include <string>

static void check(bool condition, const char* label) {
    if (!condition) {
        std::fprintf(stderr, "FAIL: %s\n", label);
        std::exit(1);
    }
}

static void expectRejected(const RomProfileResult& r, const std::string& reason,
                           const char* label) {
    check(!r.unlock_supported, label);
    check(r.reason == reason, label);
}

int main(int argc, char** argv) {
    check(argc == 2, "arg");
    const std::string base = argv[1];
    const std::string etc = base + "/zui_etc";

    // Real ZUI 14.0.280_230626 SDK 30 vendor freeze with Keymaster 4.1:
    // dynamic ELF verification only (never static strict pinning for KM 4.1).
    {
        const RomProfileResult r = detectRomProfile(base + "/zui14_real", etc);
        check(r.profile_id == "zui14_a12", "zui14 profile");
        check(r.vendor_sdk == 30, "zui14 sdk30");
        check(r.vendor_release == "11", "zui14 release freeze");
        check(r.vendor_incremental == "14.0.280_230626", "zui14 incremental");
        check(r.pin_mode == "dynamic_elf_verified", "zui14 km41 dynamic pin");
        check(r.pin_file.empty(), "zui14 km41 pin file cleared");
        check(r.hal_keymaster == "hidl_4_1", "zui14 keymaster 4.1");
        check(r.hal_gatekeeper == "hidl_1_0", "zui14 gatekeeper");
        check(r.data_fs == "f2fs", "zui14 f2fs");
        check(r.data_mount_opts == "ro,inlinecrypt,disable_roll_forward", "zui14 opts");
        check(r.metadata_encryption == "none", "zui14 metadata");
        check(r.elf_verified, "zui14 elf");
        check(r.unlock_supported, "zui14 unlock");
        check(r.reason.empty(), "zui14 reason");
    }
    // Exact ZUI 14.0.280_230626 with Keymaster 4.0 and pin file uses strict pin.
    {
        const RomProfileResult r = detectRomProfile(base + "/zui14_km40", etc);
        check(r.profile_id == "zui14_a12", "zui14 km40 profile");
        check(r.vendor_incremental == "14.0.280_230626", "zui14 km40 incremental");
        check(r.pin_mode == "strict_sha256", "zui14 km40 pin");
        check(r.pin_file == etc + "/j706f-zui14.sha256", "zui14 km40 pin file");
        check(r.hal_keymaster == "hidl_4_0", "zui14 km40 keymaster");
        check(r.unlock_supported, "zui14 km40 unlock");
        check(r.reason.empty(), "zui14 km40 reason");
    }
    // Other ZUI 14 incrementals use dynamic ELF verification even with KM 4.0.
    {
        const RomProfileResult r = detectRomProfile(base + "/zui14_other", etc);
        check(r.profile_id == "zui14_a12", "zui14 other profile");
        check(r.vendor_incremental == "14.0.281_230901", "zui14 other incremental");
        check(r.pin_mode == "dynamic_elf_verified", "zui14 other dynamic pin");
        check(r.pin_file.empty(), "zui14 other pin file cleared");
        check(r.hal_keymaster == "hidl_4_0", "zui14 other keymaster");
        check(r.unlock_supported, "zui14 other unlock");
        check(r.reason.empty(), "zui14 other reason");
    }
    // Android 12+ custom ROM retaining HIDL Keymaster 4.1 is supported.
    {
        const RomProfileResult r = detectRomProfile(base + "/custom_km41", etc);
        check(r.profile_id == "custom_rom", "custom km41 profile");
        check(r.pin_mode == "dynamic_elf_verified", "custom km41 pin");
        check(r.hal_keymaster == "hidl_4_1", "custom km41 keymaster");
        check(r.unlock_supported, "custom km41 unlock");
        check(r.reason.empty(), "custom km41 reason");
    }
    // Keymaster 4.1 with metadata encryption and AIDL KeyMint stay fail-closed.
    {
        const RomProfileResult r = detectRomProfile(base + "/zui14_meta", etc);
        check(r.profile_id == "zui14_a12", "zui14 meta profile");
        check(r.hal_keymaster == "hidl_4_1", "zui14 meta keymaster");
        check(r.metadata_encryption == "aes-256-xts", "zui14 meta value");
        expectRejected(r, "metadata_encryption_not_yet_supported", "zui14 meta rejected");
    }
    {
        const RomProfileResult r = detectRomProfile(base + "/zui14_aidl", etc);
        check(r.profile_id == "zui14_a12", "zui14 aidl profile");
        check(r.hal_keymaster == "aidl_keymint", "zui14 aidl keymaster");
        expectRejected(r, "keymint_aidl_not_yet_supported", "zui14 aidl rejected");
    }
    return 0;
}
"""


class V11FeaturesTest(unittest.TestCase):
    def test_ota_policy_host_harness(self):
        with tempfile.TemporaryDirectory() as tmp:
            inc = Path(tmp) / "sys"
            inc.mkdir()
            (inc / "system_properties.h").write_text(MACRO_MOCK_PROP)
            binary = Path(tmp) / "ota_policy_test"
            subprocess.run(
                ["g++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                 "-I", str(ROOT / "bootctrl"), "-I", tmp,
                 "-x", "c++", "-", "-lcrypto", "-o", str(binary)],
                input=OTA_HARNESS, text=True, check=True,
            )
            subprocess.run([str(binary)], check=True)

    def test_keystore2_host_harness(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "keystore2_test"
            subprocess.run(
                ["g++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                 "-I", str(ROOT / "bootctrl"),
                 "-x", "c++", "-", "-lsqlite3", "-o", str(binary)],
                input=KEYSTORE2_HARNESS, text=True, check=True,
            )
            subprocess.run([str(binary), tmp], check=True)

    def test_zui14_real_profile_and_keymaster41(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            zui_etc = base / "zui_etc"
            zui_etc.mkdir()
            (zui_etc / "j706f-zui14.sha256").write_text(
                (ROOT / "recovery/root/j706f-zui14.sha256").read_text())
            make_vendor(base, "zui14_real", make_props(), "4.1")
            make_vendor(base, "zui14_km40", make_props(), "4.0")
            make_vendor(
                base, "zui14_other",
                make_props(**{"ro.vendor.build.version.incremental": "14.0.281_230901"}),
                "4.0",
            )
            make_vendor(
                base, "custom_km41",
                make_props(**{
                    "ro.vendor.build.version.incremental": "lineage_J706F",
                    "ro.vendor.build.fingerprint": "Lenovo/TB-J706F/J706F:11/LINEAGE/release-keys",
                    "ro.vendor.config.zui.devicetype": "",
                }),
                "4.1",
            )
            make_vendor(base, "zui14_meta", make_props(), "4.1", fstab=F2FS_METADATA)
            make_vendor(base, "zui14_aidl", make_props(), aidl=True)
            binary = base / "zui14_profile_test"
            subprocess.run(
                ["g++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                 "-I", str(ROOT / "bootctrl"), "-x", "c++", "-",
                 "-o", str(binary)],
                input=ZUI14_HARNESS, text=True, check=True,
            )
            subprocess.run([str(binary), tmp], check=True)

            tool = base / "j706f-profile"
            subprocess.run(
                ["g++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                 "-I", str(ROOT / "bootctrl"),
                 str(ROOT / "bootctrl/ProfileTool.cpp"), "-o", str(tool)],
                check=True,
            )
            env = subprocess.run(
                [str(tool), "--env", str(base / "zui14_real")],
                capture_output=True, text=True, check=True,
            )
            for line in (
                "PROFILE_ID=zui14_a12",
                "HAL_KEYMASTER=hidl_4_1",
                "UNLOCK_SUPPORTED=1",
                "DATA_FS=f2fs",
            ):
                self.assertIn(line, env.stdout)

    def test_writable_removable_storage_and_verifier(self):
        fstab = (ROOT / "recovery/recovery.fstab").read_text()
        lines = [line.split() for line in fstab.splitlines()
                 if line.strip() and not line.lstrip().startswith("#")]
        removable = {}
        logical = {}
        for fields in lines:
            if fields[0].startswith("/devices/"):
                self.assertEqual(fields[2], "vfat")
                self.assertEqual(fields[3], "rw,nosuid,nodev")
                self.assertEqual(
                    fields[4],
                    "wait,removable,storage,backup=0,wipeingui=0,canbewiped=0")
                removable[fields[1]] = fields[0]
            elif fields[0] in ("system", "system_ext", "product", "vendor"):
                self.assertEqual(fields[2], "ext4")
                self.assertEqual(fields[3], "ro,noload")
                self.assertNotIn("/data", fields)
                self.assertNotIn("/metadata", fields)
                logical[fields[0]] = fields[3]
            else:
                self.assertNotIn(fields[1], ("/data", "/metadata"))
        self.assertEqual(set(removable), {"/external_sd", "/usb-otg"})
        self.assertEqual(set(logical), {"system", "system_ext", "product", "vendor"})
        self.assertNotIn("/data", fstab)
        self.assertNotIn("/metadata", fstab)

        # Partition map accepts writable removable media only for v1.1.0.
        verify_source.check_partition_map(
            fstab, usb_otg=True, media=True, backups=True, flash_os=True,
            writable_media=True)
        with self.assertRaises(ValueError):
            verify_source.check_partition_map(
                fstab, usb_otg=True, media=True, backups=True, flash_os=True,
                writable_media=False)
        old_ro = fstab.replace("rw,nosuid,nodev", "ro,nosuid,nodev")
        verify_source.check_partition_map(
            old_ro, usb_otg=True, media=True, backups=True, flash_os=True,
            writable_media=False)
        with self.assertRaises(ValueError):
            verify_source.check_partition_map(
                old_ro, usb_otg=True, media=True, backups=True, flash_os=True,
                writable_media=True)

        pins = (ROOT / "recovery/root/j706f-zui14.sha256").read_text()
        pin_lines = pins.splitlines()
        self.assertEqual(len(pin_lines), 30)
        seen = set()
        for line in pin_lines:
            match = re.fullmatch(r"([0-9a-f]{64})  (/vendor/\S+)", line)
            self.assertIsNotNone(match, line)
            self.assertTrue(match.group(2).startswith("/vendor/"))
            self.assertNotIn(match.group(2), seen)
            seen.add(match.group(2))

    def test_v1_1_version_wiring_and_sources(self):
        board = (ROOT / "BoardConfig.mk").read_text()
        self.assertIn("TW_DEVICE_VERSION := J706F-v1.1.0\n", board)

        product = (ROOT / "twrp_J706F.mk").read_text()
        self.assertIn(
            "device/lenovo/J706F/recovery/root/j706f-zui14.sha256:"
            "recovery/root/system/etc/j706f-zui14.sha256", product)
        self.assertRegex(product, r"PRODUCT_PACKAGES\s*\+?=.*\bupdate_engine_sideload\b")

        rc = (ROOT / "recovery/root/init.recovery.qcom.rc").read_text()
        service = re.search(
            r"^service j706f-keymaster-41 /vendor/bin/hw/"
            r"android\.hardware\.keymaster@4\.1-service-qti\n"
            r"    disabled\n    oneshot\n    user system\n"
            r"    group system drmrpc\n"
            r"    setenv LD_LIBRARY_PATH /system/lib64:/vendor/lib64:/vendor/lib64/hw\n"
            r"    seclabel u:r:recovery:s0",
            rc, re.M)
        self.assertIsNotNone(service)

        security = (ROOT / "recovery/root/j706f-security.sh").read_text()
        self.assertIn("j706f-keymaster-41", security)
        self.assertIn('km_svc=j706f-keymaster-41', security)
        self.assertIn(
            "hidl android.hardware.keymaster@4.1::IKeymasterDevice/default registered",
            security)
        self.assertIn("${HAL_KEYMASTER:-hidl_4_0}", security)
        subprocess.run(["sh", "-n", str(ROOT / "recovery/root/j706f-security.sh")],
                       check=True)
        subprocess.run(["sh", "-n", str(ROOT / "recovery/root/j706f-data.sh")],
                       check=True)

        profiles = (ROOT / "recovery/root/j706f-profiles.conf").read_text()
        self.assertIn("strict_sha256", profiles)
        self.assertIn("j706f-zui14.sha256", profiles)
        self.assertIn("4.1", profiles)
        self.assertIn("fail-closed", profiles.lower())

        decrypt = (ROOT / "bootctrl/DecryptData.cpp").read_text()
        self.assertIn('#include "Keystore2.h"', decrypt)
        self.assertIn('"init.svc.j706f-keymaster-41"', decrypt)
        self.assertIn("file:/data/system/locksettings.db?immutable=1", decrypt)
        self.assertIn("SQLITE_OPEN_URI", decrypt)
        self.assertIn("loadKeystore2SyntheticBlob", decrypt)
        self.assertIn('"/data/misc/keystore/persistent.sqlite"', decrypt)

        profile_tool = (ROOT / "bootctrl/ProfileTool.cpp").read_text()
        self.assertIn("HAL_KEYMASTER=%s", profile_tool)
        rom = (ROOT / "bootctrl/RomProfile.h").read_text()
        self.assertIn('ro.vendor.config.zui.devicetype', rom)
        self.assertIn('"J706F_PRC"', rom)
        self.assertIn('":12/"', rom)
        self.assertIn("startsWith(result.vendor_incremental, \"14.\")", rom)
        self.assertNotIn("keymaster_4_1_not_yet_supported", rom)
        self.assertIn('result.hal_keymaster == "hidl_4_1"', rom)

        verifier = (ROOT / "verify_source.py").read_text()
        choice_line = next(
            line for line in verifier.splitlines()
            if "parser.add_argument('--version'" in line)
        for version in ("'v1.0'", "'v1.0.1'", "'v1.0.2'", "'v1.1.0'"):
            self.assertIn(version, choice_line)
        self.assertIn("default='v1.1.0'", choice_line)
        for marker in (
            "writable_media=v1_1",
            "update_engine_sideload",
            "j706f-zui14.sha256",
            "j706f-keymaster-41",
            "J706F: controlled A/B payload.bin OTA allowed",
        ):
            self.assertIn(marker, verifier)

        readme = (ROOT / "README.md").read_text()
        self.assertIn("J706F-v1.1.0", readme)
        self.assertIn("verify_source.py --version v1.1.0", readme)
        todo = (ROOT / "TODO.md").read_text()
        self.assertIn("[x]", todo)
        self.assertIn("v1.1.0", todo)


if __name__ == "__main__":
    unittest.main()
