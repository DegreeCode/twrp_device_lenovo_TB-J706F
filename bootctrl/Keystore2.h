#pragma once
// Read-only Android 12+ Keystore 2.0 synthetic-password key blob loader.
// Pure C++17 + SQLite so it can be unit-tested on the host without touching
// userdata or creating WAL/SHM sidecar files.

#include <sqlite3.h>

#include <cstdint>
#include <string>
#include <vector>

namespace j706f {

inline bool loadKeystore2SyntheticBlob(const std::string& dbPath,
                                       const std::string& handleHex,
                                       std::vector<uint8_t>& kmBlobOut) {
    kmBlobOut.clear();
    if (dbPath.empty() || handleHex.empty()) return false;
    if (dbPath.find('?') != std::string::npos ||
        dbPath.find('#') != std::string::npos ||
        dbPath.find('%') != std::string::npos ||
        dbPath.find('\0') != std::string::npos) {
        return false;
    }

    const std::string uri = "file:" + dbPath + "?immutable=1";
    sqlite3* db = nullptr;
    const int openFlags =
        SQLITE_OPEN_READONLY | SQLITE_OPEN_URI | SQLITE_OPEN_NOMUTEX;
    if (sqlite3_open_v2(uri.c_str(), &db, openFlags, nullptr) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return false;
    }
    auto closeDb = [&db]() {
        if (db) {
            sqlite3_close(db);
            db = nullptr;
        }
    };

    std::string paddedHex = handleHex;
    while (paddedHex.size() < 16) paddedHex.insert(paddedHex.begin(), '0');
    const std::string aliasPlain = "synthetic_password_" + handleHex;
    const std::string aliasPadded = "synthetic_password_" + paddedHex;

    const char* const kBlobSql =
        "SELECT b.id, b.blob FROM blobentry b JOIN keyentry k "
        "ON b.keyentryid = k.id WHERE k.domain = 0 AND k.namespace = 1000 "
        "AND (k.alias = ?1 OR k.alias = ?2 OR k.alias = CAST(?1 AS BLOB) "
        "OR k.alias = CAST(?2 AS BLOB)) AND b.subcomponent_type = 0 "
        "AND k.state = 1 "
        "ORDER BY k.id DESC, b.id DESC LIMIT 1";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, kBlobSql, -1, &stmt, nullptr) != SQLITE_OK) {
        closeDb();
        return false;
    }
    if (sqlite3_bind_text(stmt, 1, aliasPlain.c_str(), -1,
                          SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_text(stmt, 2, aliasPadded.c_str(), -1,
                          SQLITE_TRANSIENT) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        closeDb();
        return false;
    }
    if (sqlite3_step(stmt) != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        closeDb();
        return false;
    }
    const sqlite3_int64 blobId = sqlite3_column_int64(stmt, 0);
    const void* rawBlob = sqlite3_column_blob(stmt, 1);
    const int rawSize = sqlite3_column_bytes(stmt, 1);
    if (!rawBlob || rawSize <= 0) {
        sqlite3_finalize(stmt);
        closeDb();
        return false;
    }
    std::vector<uint8_t> blob(
        static_cast<const uint8_t*>(rawBlob),
        static_cast<const uint8_t*>(rawBlob) + static_cast<size_t>(rawSize));
    sqlite3_finalize(stmt);
    stmt = nullptr;

    // Fail closed on super-encrypted blobs when Android 12+ metadata exists.
    sqlite3_stmt* tableStmt = nullptr;
    if (sqlite3_prepare_v2(
            db,
            "SELECT 1 FROM sqlite_master WHERE type = 'table' "
            "AND name = 'blobmetadata' LIMIT 1",
            -1, &tableStmt, nullptr) != SQLITE_OK) {
        closeDb();
        return false;
    }
    const int tableStep = sqlite3_step(tableStmt);
    const bool hasMetadataTable = tableStep == SQLITE_ROW;
    sqlite3_finalize(tableStmt);
    tableStmt = nullptr;
    if (tableStep != SQLITE_ROW && tableStep != SQLITE_DONE) {
        closeDb();
        return false;
    }
    if (hasMetadataTable) {
        sqlite3_stmt* metaStmt = nullptr;
        if (sqlite3_prepare_v2(
                db,
                "SELECT 1 FROM blobmetadata WHERE blobentryid = ? "
                "AND tag = 0 LIMIT 1",
                -1, &metaStmt, nullptr) != SQLITE_OK) {
            closeDb();
            return false;
        }
        if (sqlite3_bind_int64(metaStmt, 1, blobId) != SQLITE_OK) {
            sqlite3_finalize(metaStmt);
            closeDb();
            return false;
        }
        const int metaStep = sqlite3_step(metaStmt);
        const bool superEncrypted = metaStep == SQLITE_ROW;
        sqlite3_finalize(metaStmt);
        if (metaStep != SQLITE_ROW && metaStep != SQLITE_DONE) {
            closeDb();
            return false;
        }
        if (superEncrypted) {
            closeDb();
            return false;
        }
    }

    kmBlobOut.swap(blob);
    closeDb();
    return !kmBlobOut.empty();
}

}  // namespace j706f
