#pragma once

#include "Slots.h"

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fs.h>
#include <map>
#include <string>
#include <string_view>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace j706f {

constexpr size_t kGptSectorBytes = 4096;
constexpr uint32_t kGptHeaderBytes = 92;
constexpr uint32_t kGptEntryBytes = 128;
constexpr uint32_t kGptMaxEntries = 128;
constexpr uint8_t kAbSlotActiveVal = 0x3F;
constexpr uint8_t kBootLunAId = 1;
constexpr uint8_t kBootLunBId = 2;

struct GptHeaderInfo {
    std::array<uint8_t, 16> disk_guid{};
    uint64_t my_lba = 0;
    uint64_t alt_lba = 0;
    uint64_t first_usable_lba = 0;
    uint64_t last_usable_lba = 0;
    uint64_t entry_lba = 0;
    uint32_t entry_count = 0;
    uint32_t entry_size = 0;
    uint32_t header_size = 0;
    uint32_t header_crc32 = 0;
    uint32_t entries_crc32 = 0;
};

struct GptDiskImage {
    uint64_t disk_sectors = 0;
    std::array<uint8_t, kGptSectorBytes> primary_hdr{};
    std::array<uint8_t, kGptSectorBytes> backup_hdr{};
    std::vector<uint8_t> primary_entries;
    std::vector<uint8_t> backup_entries;
    uint64_t ent_lba_primary = 0;
    uint64_t ent_lba_backup = 0;
    uint64_t alt_lba = 0;
    uint32_t entry_count = 0;
    uint32_t entry_size = 0;
};

template <class T>
inline void storeGpt(uint8_t* p, T value) {
    std::memcpy(p, &value, sizeof(value));
}

inline GptHeaderInfo parseGptHeader(const uint8_t* h) {
    GptHeaderInfo info{};
    std::memcpy(info.disk_guid.data(), h + 56, info.disk_guid.size());
    info.header_size = load<uint32_t>(h + 12);
    info.header_crc32 = load<uint32_t>(h + 16);
    info.my_lba = load<uint64_t>(h + 24);
    info.alt_lba = load<uint64_t>(h + 32);
    info.first_usable_lba = load<uint64_t>(h + 40);
    info.last_usable_lba = load<uint64_t>(h + 48);
    info.entry_lba = load<uint64_t>(h + 72);
    info.entry_count = load<uint32_t>(h + 80);
    info.entry_size = load<uint32_t>(h + 84);
    info.entries_crc32 = load<uint32_t>(h + 88);
    return info;
}

inline uint64_t gptEntryArrayBytes(uint32_t count, uint32_t size) {
    return static_cast<uint64_t>(count) * static_cast<uint64_t>(size);
}

inline uint64_t gptEntryArraySectors(uint32_t count, uint32_t size) {
    const uint64_t bytes = gptEntryArrayBytes(count, size);
    return (bytes + kGptSectorBytes - 1) / kGptSectorBytes;
}

inline bool gptSectorByteOffset(uint64_t sector, uint64_t& out) {
    if (sector > UINT64_MAX / static_cast<uint64_t>(kGptSectorBytes)) return false;
    out = sector * static_cast<uint64_t>(kGptSectorBytes);
    return true;
}

inline bool gptHeaderCrcValid(const uint8_t* h) {
    uint8_t copy[kGptHeaderBytes];
    std::memcpy(copy, h, sizeof(copy));
    std::memset(copy + 16, 0, 4);
    return static_cast<uint32_t>(crc32(0, copy, static_cast<uInt>(sizeof(copy)))) ==
           load<uint32_t>(h + 16);
}

inline void updateGptHeaderCrc(std::array<uint8_t, kGptSectorBytes>& h) {
    storeGpt<uint32_t>(h.data() + 16, 0);
    const uint32_t crc = static_cast<uint32_t>(
        crc32(0, h.data(), static_cast<uInt>(kGptHeaderBytes)));
    storeGpt<uint32_t>(h.data() + 16, crc);
}

inline bool validateGptPair(const GptDiskImage& img, std::string* err = nullptr) {
    auto fail = [&](const char* message) {
        if (err) *err = message;
        return false;
    };
    if (img.disk_sectors < 16) return fail("GPT: disk is smaller than 16 sectors");
    if (img.primary_hdr.size() != kGptSectorBytes ||
        img.backup_hdr.size() != kGptSectorBytes)
        return fail("GPT: invalid header buffer size");
    if (std::memcmp(img.primary_hdr.data(), "EFI PART", 8) != 0 ||
        std::memcmp(img.backup_hdr.data(), "EFI PART", 8) != 0)
        return fail("GPT: invalid header signature");

    const GptHeaderInfo p = parseGptHeader(img.primary_hdr.data());
    const GptHeaderInfo b = parseGptHeader(img.backup_hdr.data());
    if (p.header_size != kGptHeaderBytes || b.header_size != kGptHeaderBytes)
        return fail("GPT: unsupported header size");
    if (p.entry_size != kGptEntryBytes || b.entry_size != kGptEntryBytes)
        return fail("GPT: unsupported entry size");
    if (p.entry_count == 0 || p.entry_count > kGptMaxEntries ||
        b.entry_count == 0 || b.entry_count > kGptMaxEntries)
        return fail("GPT: invalid partition entry count");
    if (p.my_lba != 1 || p.alt_lba != img.disk_sectors - 1 ||
        b.my_lba != p.alt_lba || b.alt_lba != 1)
        return fail("GPT: invalid primary/backup LBA geometry");
    if (p.first_usable_lba != b.first_usable_lba ||
        p.last_usable_lba != b.last_usable_lba ||
        p.disk_guid != b.disk_guid || p.entry_count != b.entry_count ||
        p.entry_size != b.entry_size)
        return fail("GPT: primary/backup header mismatch");
    if (p.first_usable_lba > p.last_usable_lba ||
        p.last_usable_lba >= p.alt_lba)
        return fail("GPT: invalid usable LBA range");

    if (img.ent_lba_primary != p.entry_lba || img.ent_lba_backup != b.entry_lba ||
        img.alt_lba != p.alt_lba || img.entry_count != p.entry_count ||
        img.entry_size != p.entry_size)
        return fail("GPT: parsed geometry mismatch");

    const uint64_t primary_bytes = gptEntryArrayBytes(p.entry_count, p.entry_size);
    const uint64_t backup_bytes = gptEntryArrayBytes(b.entry_count, b.entry_size);
    const uint64_t primary_sectors = gptEntryArraySectors(p.entry_count, p.entry_size);
    const uint64_t backup_sectors = gptEntryArraySectors(b.entry_count, b.entry_size);
    if (img.primary_entries.size() != primary_bytes ||
        img.backup_entries.size() != backup_bytes)
        return fail("GPT: entry array size mismatch");

    if (p.entry_lba < 2) return fail("GPT: primary entries overlap header");
    if (p.entry_lba > p.first_usable_lba ||
        primary_sectors > p.first_usable_lba - p.entry_lba)
        return fail("GPT: primary entries exceed usable area");
    if (b.entry_lba <= p.last_usable_lba)
        return fail("GPT: backup entries overlap usable area");
    if (b.entry_lba > b.my_lba || backup_sectors > b.my_lba - b.entry_lba)
        return fail("GPT: backup entries exceed backup header");

    if (!gptHeaderCrcValid(img.primary_hdr.data()) ||
        !gptHeaderCrcValid(img.backup_hdr.data()))
        return fail("GPT: header CRC32 mismatch");
    const uint32_t primary_crc = static_cast<uint32_t>(
        crc32(0, img.primary_entries.data(), static_cast<uInt>(img.primary_entries.size())));
    const uint32_t backup_crc = static_cast<uint32_t>(
        crc32(0, img.backup_entries.data(), static_cast<uInt>(img.backup_entries.size())));
    if (primary_crc != p.entries_crc32 || backup_crc != b.entries_crc32)
        return fail("GPT: partition entry array CRC32 mismatch");
    if (img.primary_entries != img.backup_entries)
        return fail("GPT: primary and backup entry arrays differ");
    return true;
}

inline bool preadAll(int fd, void* buffer, size_t length, uint64_t offset) {
    auto* out = static_cast<uint8_t*>(buffer);
    size_t done = 0;
    while (done < length) {
        const uint64_t at = offset + done;
        if (at > static_cast<uint64_t>(INT64_MAX)) return false;
        ssize_t n = 0;
        do {
            n = pread(fd, out + done, length - done, static_cast<off_t>(at));
        } while (n < 0 && errno == EINTR);
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

inline bool pwriteAll(int fd, const void* buffer, size_t length, uint64_t offset) {
    const auto* in = static_cast<const uint8_t*>(buffer);
    size_t done = 0;
    while (done < length) {
        const uint64_t at = offset + done;
        if (at > static_cast<uint64_t>(INT64_MAX)) return false;
        ssize_t n = 0;
        do {
            n = pwrite(fd, in + done, length - done, static_cast<off_t>(at));
        } while (n < 0 && errno == EINTR);
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

inline bool readGptPair(int fd, GptDiskImage& out, std::string* err = nullptr) {
    auto fail = [&](const char* message) {
        if (err) *err = message;
        return false;
    };
    if (fd < 0) return fail("GPT: invalid file descriptor");
    struct stat st{};
    if (fstat(fd, &st) != 0) return fail("GPT: cannot stat disk");
    uint64_t disk_bytes = 0;
    uint64_t sector_size = kGptSectorBytes;
    if (S_ISREG(st.st_mode)) {
        if (st.st_size < 0) return fail("GPT: invalid regular file size");
        disk_bytes = static_cast<uint64_t>(st.st_size);
    } else if (S_ISBLK(st.st_mode)) {
        int block_sector = 0;
        if (ioctl(fd, BLKSSZGET, &block_sector) != 0 || block_sector <= 0)
            return fail("GPT: cannot query block sector size");
        uint64_t capacity = 0;
        if (ioctl(fd, BLKGETSIZE64, &capacity) != 0)
            return fail("GPT: cannot query block device size");
        sector_size = static_cast<uint64_t>(block_sector);
        disk_bytes = capacity;
    } else {
        return fail("GPT: unsupported file type");
    }
    if (sector_size != kGptSectorBytes) return fail("GPT: unsupported sector size");
    if (disk_bytes / kGptSectorBytes < 16) return fail("GPT: disk is smaller than 16 sectors");
    const uint64_t disk_sectors = disk_bytes / kGptSectorBytes;

    GptDiskImage tmp{};
    tmp.disk_sectors = disk_sectors;
    uint64_t backupHeaderOffset = 0;
    if (!gptSectorByteOffset(disk_sectors - 1, backupHeaderOffset))
        return fail("GPT: disk offset overflow");
    if (!preadAll(fd, tmp.primary_hdr.data(), kGptSectorBytes, kGptSectorBytes) ||
        !preadAll(fd, tmp.backup_hdr.data(), kGptSectorBytes, backupHeaderOffset))
        return fail("GPT: cannot read headers");

    const GptHeaderInfo p = parseGptHeader(tmp.primary_hdr.data());
    const GptHeaderInfo b = parseGptHeader(tmp.backup_hdr.data());
    if (p.entry_count == 0 || p.entry_count > kGptMaxEntries ||
        p.entry_size != kGptEntryBytes ||
        b.entry_count == 0 || b.entry_count > kGptMaxEntries ||
        b.entry_size != kGptEntryBytes)
        return fail("GPT: invalid entry table geometry");

    const uint64_t primary_bytes = gptEntryArrayBytes(p.entry_count, p.entry_size);
    const uint64_t backup_bytes = gptEntryArrayBytes(b.entry_count, b.entry_size);
    const uint64_t primary_sectors = gptEntryArraySectors(p.entry_count, p.entry_size);
    const uint64_t backup_sectors = gptEntryArraySectors(b.entry_count, b.entry_size);
    if (p.entry_lba > disk_sectors || primary_sectors > disk_sectors - p.entry_lba ||
        b.entry_lba > disk_sectors || backup_sectors > disk_sectors - b.entry_lba)
        return fail("GPT: entry table outside disk");

    tmp.primary_entries.resize(static_cast<size_t>(primary_bytes));
    tmp.backup_entries.resize(static_cast<size_t>(backup_bytes));
    uint64_t primaryEntryOffset = 0;
    uint64_t backupEntryOffset = 0;
    if (!gptSectorByteOffset(p.entry_lba, primaryEntryOffset) ||
        !gptSectorByteOffset(b.entry_lba, backupEntryOffset))
        return fail("GPT: disk offset overflow");
    if (!preadAll(fd, tmp.primary_entries.data(), tmp.primary_entries.size(),
                  primaryEntryOffset) ||
        !preadAll(fd, tmp.backup_entries.data(), tmp.backup_entries.size(),
                  backupEntryOffset))
        return fail("GPT: cannot read entry tables");

    tmp.ent_lba_primary = p.entry_lba;
    tmp.ent_lba_backup = b.entry_lba;
    tmp.alt_lba = p.alt_lba;
    tmp.entry_count = p.entry_count;
    tmp.entry_size = p.entry_size;
    out = std::move(tmp);
    return true;
}

inline bool gptEntryUsed(const uint8_t* entry) {
    for (size_t i = 0; i < 16; ++i) {
        if (entry[i] != 0) return true;
    }
    return false;
}

inline std::u16string gptEntryName(const uint8_t* entry) {
    std::u16string name;
    name.reserve(36);
    for (size_t i = 0; i < 36; ++i) {
        const uint16_t unit = load<uint16_t>(entry + 56 + i * 2);
        if (unit == 0) break;
        name.push_back(static_cast<char16_t>(unit));
    }
    return name;
}

inline bool inspectBootSlots(const GptDiskImage& sde, std::string_view suffix,
                             j706f::Slots& out, std::string* err = nullptr) {
    auto fail = [&](const char* message) {
        if (err) *err = message;
        return false;
    };
    if (suffix != "_a" && suffix != "_b")
        return fail("GPT: invalid boot slot suffix");
    if (!validateGptPair(sde, err)) return false;

    bool found_a = false;
    bool found_b = false;
    uint8_t flag_a = 0;
    uint8_t flag_b = 0;
    const uint8_t* entries = sde.primary_entries.data();
    for (uint32_t i = 0; i < sde.entry_count; ++i) {
        const uint8_t* entry = entries + static_cast<size_t>(i) * sde.entry_size;
        if (!gptEntryUsed(entry)) continue;
        const std::u16string name = gptEntryName(entry);
        if (name == u"boot_a") {
            if (found_a) return fail("GPT: duplicate boot_a entry");
            found_a = true;
            flag_a = entry[54];
        } else if (name == u"boot_b") {
            if (found_b) return fail("GPT: duplicate boot_b entry");
            found_b = true;
            flag_b = entry[54];
        }
    }
    if (!found_a || !found_b) return fail("GPT: missing boot_a or boot_b entry");
    if (((flag_a ^ flag_b) & kActive) == 0)
        return fail("GPT: boot_a/boot_b active flag is not exact");

    j706f::Slots result{};
    result.current = suffix == "_a" ? 0 : 1;
    result.flags[0] = flag_a;
    result.flags[1] = flag_b;
    result.active = (flag_a & kActive) ? 0 : 1;
    out = result;
    return true;
}

enum class SwitchPlanStatus { kError, kAlreadyActive, kReady };
enum class SwitchMode { kManual, kVerifiedOta };

struct SlotPair {
    bool has_a = false;
    bool has_b = false;
    size_t a = 0;
    size_t b = 0;
};

inline void swapSlotPair(uint8_t* entries, uint32_t entry_size, const SlotPair& pair,
                         uint32_t active_slot, uint32_t target) {
    uint8_t* entry_a = entries + pair.a * entry_size;
    uint8_t* entry_b = entries + pair.b * entry_size;
    uint8_t* old_active = active_slot == 0 ? entry_a : entry_b;
    uint8_t* old_inactive = active_slot == 0 ? entry_b : entry_a;
    uint8_t* new_active = target == 0 ? entry_a : entry_b;

    std::array<uint8_t, 16> active_guid{};
    std::array<uint8_t, 16> inactive_guid{};
    std::memcpy(active_guid.data(), old_active, active_guid.size());
    std::memcpy(inactive_guid.data(), old_inactive, inactive_guid.size());
    std::memcpy(new_active, active_guid.data(), active_guid.size());
    std::memcpy(old_active, inactive_guid.data(), inactive_guid.size());

    new_active[54] = kAbSlotActiveVal;
    old_active[54] = static_cast<uint8_t>(old_active[54] & ~kActive);
}

inline void resealGptEntries(GptDiskImage& next) {
    const uint32_t entry_crc = static_cast<uint32_t>(crc32(
        0, next.primary_entries.data(), static_cast<uInt>(next.primary_entries.size())));
    storeGpt<uint32_t>(next.primary_hdr.data() + 88, entry_crc);
    storeGpt<uint32_t>(next.backup_hdr.data() + 88, entry_crc);
    updateGptHeaderCrc(next.primary_hdr);
    updateGptHeaderCrc(next.backup_hdr);
}

inline SwitchPlanStatus planSlotSwitch(const GptDiskImage& current, uint32_t target,
                                       bool require_boot_entry, GptDiskImage& updated,
                                       std::string* err = nullptr,
                                       SwitchMode mode = SwitchMode::kManual) {
    auto fail = [&](const char* message) {
        if (err) *err = message;
        return SwitchPlanStatus::kError;
    };
    if (mode != SwitchMode::kManual && mode != SwitchMode::kVerifiedOta)
        return fail("GPT: invalid switch mode");
    if (target >= 2) return fail("GPT: target slot is invalid");
    if (!validateGptPair(current, err)) return SwitchPlanStatus::kError;

    std::map<std::u16string, SlotPair> pairs;
    const uint8_t* entries = current.primary_entries.data();
    for (uint32_t i = 0; i < current.entry_count; ++i) {
        const uint8_t* entry = entries + static_cast<size_t>(i) * current.entry_size;
        if (!gptEntryUsed(entry)) continue;
        const std::u16string name = gptEntryName(entry);
        if (name.size() < 2 || name[name.size() - 2] != u'_') continue;
        const char16_t slot = name[name.size() - 1];
        if (slot != u'a' && slot != u'b') continue;
        const std::u16string prefix = name.substr(0, name.size() - 2);
        SlotPair& pair = pairs[prefix];
        if (slot == u'a') {
            if (pair.has_a) return fail("GPT: duplicate _a partition name");
            pair.has_a = true;
            pair.a = static_cast<size_t>(i);
        } else {
            if (pair.has_b) return fail("GPT: duplicate _b partition name");
            pair.has_b = true;
            pair.b = static_cast<size_t>(i);
        }
    }
    if (pairs.empty()) return fail("GPT: no A/B slot pairs found");
    for (const auto& item : pairs) {
        if (!item.second.has_a || !item.second.has_b)
            return fail("GPT: A/B pair is missing its partner");
    }

    if (require_boot_entry) {
        const auto boot = pairs.find(u"boot");
        if (boot == pairs.end()) return fail("GPT: missing boot A/B pair");
        const size_t boot_index = target == 0 ? boot->second.a : boot->second.b;
        const uint8_t* boot_entry =
            entries + boot_index * static_cast<size_t>(current.entry_size);
        if (mode == SwitchMode::kVerifiedOta) {
            if (boot_entry[54] != kUnbootable)
                return fail("GPT: verified OTA target is not exactly unbootable");
        } else if ((boot_entry[54] & kUnbootable) != 0) {
            return fail("GPT: target slot is unbootable");
        }
    }

    uint32_t active_slot = 2;
    for (const auto& item : pairs) {
        const SlotPair& pair = item.second;
        const uint8_t* entry_a = entries + pair.a * current.entry_size;
        const uint8_t* entry_b = entries + pair.b * current.entry_size;
        const bool a_active = (entry_a[54] & kActive) != 0;
        const bool b_active = (entry_b[54] & kActive) != 0;
        if (a_active == b_active)
            return fail("GPT: A/B pair must have exactly one active slot");
        const uint32_t pair_active = a_active ? 0 : 1;
        if (active_slot == 2) {
            active_slot = pair_active;
        } else if (active_slot != pair_active) {
            return fail("GPT: A/B pairs disagree on the active slot");
        }
    }
    if (active_slot > 1) return fail("GPT: cannot determine active slot");
    if (active_slot == target) {
        updated = current;
        return SwitchPlanStatus::kAlreadyActive;
    }

    GptDiskImage next = current;
    std::vector<bool> is_ab(static_cast<size_t>(current.entry_count), false);
    for (const auto& item : pairs) {
        const SlotPair& pair = item.second;
        swapSlotPair(next.primary_entries.data(), next.entry_size, pair, active_slot, target);
        swapSlotPair(next.backup_entries.data(), next.entry_size, pair, active_slot, target);
        is_ab[pair.a] = true;
        is_ab[pair.b] = true;
    }

    resealGptEntries(next);

    for (uint32_t i = 0; i < next.entry_count; ++i) {
        if (is_ab[i]) continue;
        const size_t at = static_cast<size_t>(i) * next.entry_size;
        if (std::memcmp(next.primary_entries.data() + at,
                        current.primary_entries.data() + at, next.entry_size) != 0 ||
            std::memcmp(next.backup_entries.data() + at,
                        current.backup_entries.data() + at, next.entry_size) != 0)
            return fail("GPT: non-A/B entry was modified");
    }
    if (!validateGptPair(next, err)) return SwitchPlanStatus::kError;
    updated = std::move(next);
    return SwitchPlanStatus::kReady;
}

inline bool planOtaMark(const GptDiskImage& sde, const GptDiskImage& sda,
                        uint32_t current, uint32_t target, uint8_t lun,
                        GptDiskImage& marked, std::string* err = nullptr) {
    auto fail = [&](const std::string& message) {
        if (err) *err = message;
        return false;
    };
    if (current >= 2) return fail("GPT: invalid current slot");
    if (target >= 2) return fail("GPT: invalid target slot");
    if (target == current) return fail("GPT: target slot is not inactive");
    if (lun != kBootLunAId && lun != kBootLunBId)
        return fail("UFS: invalid boot LUN");
    if (static_cast<uint32_t>(lun - 1) != current)
        return fail("UFS: boot LUN does not match current slot");

    // Reuse the manual planner's CRC, pairing and cross-entry checks.
    GptDiskImage unchanged;
    if (planSlotSwitch(sde, current, true, unchanged, err) != SwitchPlanStatus::kAlreadyActive ||
        planSlotSwitch(sda, current, false, unchanged, err) != SwitchPlanStatus::kAlreadyActive)
        return fail("GPT: active slots do not match current slot");
    Slots slots{};
    if (!inspectBootSlots(sde, kSuffix[current], slots, err)) return false;
    if (!(slots.flags[current] & kSuccessful))
        return fail("GPT: source slot is not successful and bootable");

    // Until activation only this byte changes. Discard stale success, priority
    // and retry bits for the old contents of the inactive boot partition.
    GptDiskImage next = sde;
    for (size_t at = 0; at < next.primary_entries.size(); at += next.entry_size) {
        const auto* entry = next.primary_entries.data() + at;
        if (!gptEntryUsed(entry) || gptEntryName(entry) != (target ? u"boot_b" : u"boot_a"))
            continue;
        next.primary_entries[at + 54] = kUnbootable;
        next.backup_entries[at + 54] = kUnbootable;
        break;
    }
    resealGptEntries(next);
    if (!inspectBootSlots(next, kSuffix[current], slots, err) ||
        slots.flags[target] != kUnbootable) return false;
    marked = std::move(next);
    return true;
}

inline bool commitGptPair(int fd, const GptDiskImage& expected, std::string* err = nullptr) {
    auto fail = [&](const char* message) {
        if (err) *err = message;
        return false;
    };
    if (fd < 0) return fail("GPT: invalid file descriptor");
    if (!validateGptPair(expected, err)) return false;

    uint64_t backupHeaderOffset = 0;
    uint64_t backupEntryOffset = 0;
    uint64_t primaryEntryOffset = 0;
    if (!gptSectorByteOffset(expected.disk_sectors - 1, backupHeaderOffset) ||
        !gptSectorByteOffset(expected.ent_lba_backup, backupEntryOffset) ||
        !gptSectorByteOffset(expected.ent_lba_primary, primaryEntryOffset))
        return fail("GPT: disk offset overflow");
    if (!pwriteAll(fd, expected.backup_entries.data(), expected.backup_entries.size(),
                   backupEntryOffset) ||
        fsync(fd) != 0)
        return fail("GPT: backup entry table write failed");
    if (!pwriteAll(fd, expected.backup_hdr.data(), expected.backup_hdr.size(),
                   backupHeaderOffset) ||
        fsync(fd) != 0)
        return fail("GPT: backup header write failed");
    if (!pwriteAll(fd, expected.primary_entries.data(), expected.primary_entries.size(),
                   primaryEntryOffset) ||
        fsync(fd) != 0)
        return fail("GPT: primary entry table write failed");
    if (!pwriteAll(fd, expected.primary_hdr.data(), expected.primary_hdr.size(),
                   kGptSectorBytes) ||
        fsync(fd) != 0)
        return fail("GPT: primary header write failed");

    GptDiskImage verify{};
    if (!readGptPair(fd, verify, err)) return false;
    if (verify.primary_hdr != expected.primary_hdr ||
        verify.backup_hdr != expected.backup_hdr ||
        verify.primary_entries != expected.primary_entries ||
        verify.backup_entries != expected.backup_entries)
        return fail("GPT: commit readback mismatch");
    return validateGptPair(verify, err);
}

constexpr unsigned long kUfsIoctlQuery = 0x5388UL;
constexpr uint32_t kUpiuQueryOpcodeReadAttr = 0x03;
constexpr uint32_t kUpiuQueryOpcodeWriteAttr = 0x04;
constexpr uint8_t kQueryAttrIdnBootLuEn = 0x00;

struct UfsQueryData {
    uint32_t opcode;
    uint8_t idn;
    uint16_t buf_size;
    uint8_t buffer[32];
};

static_assert(offsetof(UfsQueryData, opcode) == 0, "UfsQueryData opcode offset");
static_assert(offsetof(UfsQueryData, idn) == 4, "UfsQueryData idn offset");
static_assert(offsetof(UfsQueryData, buf_size) == 6, "UfsQueryData buf_size offset");
static_assert(offsetof(UfsQueryData, buffer) == 8, "UfsQueryData buffer offset");
static_assert(sizeof(UfsQueryData) == 40, "UfsQueryData size");

inline int ufsIoctlRetry(int fd, unsigned long request, void* arg) {
    int rc = 0;
    do {
        rc = ioctl(fd, request, arg);
    } while (rc < 0 && errno == EINTR);
    return rc;
}

inline std::string findUfsScsiGenericNode(const char* xbl_by_name_path) {
    if (!xbl_by_name_path || !*xbl_by_name_path) return {};
    char resolved[PATH_MAX];
    if (!realpath(xbl_by_name_path, resolved)) return {};
    std::string path(resolved);
    const size_t slash = path.find_last_of('/');
    std::string base = slash == std::string::npos ? path : path.substr(slash + 1);
    while (!base.empty() && base.back() >= '0' && base.back() <= '9') base.pop_back();
    if (base.empty()) return {};
    const std::string directory = "/sys/block/" + base + "/device/scsi_generic";
    DIR* dir = opendir(directory.c_str());
    if (!dir) return {};
    std::string node;
    while (struct dirent* item = readdir(dir)) {
        if (item->d_name[0] == '.') continue;
        if (std::strncmp(item->d_name, "sg", 2) == 0) {
            node = std::string("/dev/") + item->d_name;
            break;
        }
    }
    closedir(dir);
    return node;
}

inline bool readUfsBootLun(int sg_fd, uint8_t& out_lun, std::string* err = nullptr) {
    if (sg_fd < 0) {
        if (err) *err = "UFS: invalid sg descriptor";
        return false;
    }
    UfsQueryData data{};
    data.opcode = kUpiuQueryOpcodeReadAttr;
    data.idn = kQueryAttrIdnBootLuEn;
    data.buf_size = sizeof(data.buffer);
    if (ufsIoctlRetry(sg_fd, kUfsIoctlQuery, &data) != 0) {
        if (err) *err = "UFS: boot LUN query ioctl failed";
        return false;
    }
    // The kernel transfers a little-endian UFS attribute u32 into buffer[];
    // on little-endian arm64/x86 the boot LUN value is buffer[0].
    out_lun = data.buffer[0];
    return true;
}

inline bool writeUfsBootLun(int sg_fd, uint8_t target_lun, std::string* err = nullptr) {
    if (sg_fd < 0) {
        if (err) *err = "UFS: invalid sg descriptor";
        return false;
    }
    if (target_lun != kBootLunAId && target_lun != kBootLunBId) {
        if (err) *err = "UFS: invalid boot LUN id";
        return false;
    }
    UfsQueryData data{};
    data.opcode = kUpiuQueryOpcodeWriteAttr;
    data.idn = kQueryAttrIdnBootLuEn;
    data.buf_size = sizeof(data.buffer);
    data.buffer[0] = target_lun;
    if (ufsIoctlRetry(sg_fd, kUfsIoctlQuery, &data) != 0) {
        if (err) *err = "UFS: boot LUN write ioctl failed";
        return false;
    }
    uint8_t actual = 0;
    if (!readUfsBootLun(sg_fd, actual, err)) return false;
    if (actual != target_lun) {
        if (err) *err = "UFS: boot LUN readback mismatch";
        return false;
    }
    return true;
}

inline bool sameGpt(const GptDiskImage& a, const GptDiskImage& b) {
    return a.disk_sectors == b.disk_sectors &&
           a.primary_hdr == b.primary_hdr && a.backup_hdr == b.backup_hdr &&
           a.primary_entries == b.primary_entries && a.backup_entries == b.backup_entries;
}

inline bool commitSlotSwitch(int sdeFd, int sdaFd, int sgFd,
                             const GptDiskImage& oldSde, const GptDiskImage& oldSda,
                             const GptDiskImage& newSde, const GptDiskImage& newSda,
                             uint8_t oldLun, uint8_t newLun, std::string* err = nullptr) {
    auto fail = [&](const std::string& message) {
        if (err) *err = message;
        return false;
    };
    if (sdeFd < 0 || sdaFd < 0 || sgFd < 0)
        return fail("GPT: invalid descriptor");
    if (oldLun != kBootLunAId && oldLun != kBootLunBId)
        return fail("UFS: invalid original boot LUN");
    if (newLun != kBootLunAId && newLun != kBootLunBId)
        return fail("UFS: invalid target boot LUN");
    if (!validateGptPair(oldSde, err) || !validateGptPair(oldSda, err) ||
        !validateGptPair(newSde, err) || !validateGptPair(newSda, err))
        return false;

    uint8_t currentLun = 0;
    std::string readErr;
    if (!readUfsBootLun(sgFd, currentLun, &readErr)) {
        std::string message = "UFS: cannot read boot LUN before commit";
        if (!readErr.empty()) message += ": " + readErr;
        return fail(message);
    }
    if (currentLun != oldLun)
        return fail("UFS: boot LUN does not match original");

    const bool updateSda = !sameGpt(oldSda, newSda);
    const bool updateLun = oldLun != newLun;

    std::string commitErr;
    if (!commitGptPair(sdeFd, newSde, &commitErr)) {
        std::string message = "sde GPT commit failed";
        if (!commitErr.empty()) message += ": " + commitErr;
        std::string rollbackErr;
        if (!commitGptPair(sdeFd, oldSde, &rollbackErr) && !rollbackErr.empty())
            message += "; sde rollback failed: " + rollbackErr;
        return fail(message);
    }
    if (updateSda) {
        commitErr.clear();
        if (!commitGptPair(sdaFd, newSda, &commitErr)) {
            std::string message = "sda GPT commit failed";
            if (!commitErr.empty()) message += ": " + commitErr;
            std::string rollbackErr;
            if (!commitGptPair(sdaFd, oldSda, &rollbackErr) &&
                !rollbackErr.empty())
                message += "; sda rollback failed: " + rollbackErr;
            std::string sdeRollbackErr;
            if (!commitGptPair(sdeFd, oldSde, &sdeRollbackErr) &&
                !sdeRollbackErr.empty())
                message += "; sde rollback failed: " + sdeRollbackErr;
            return fail(message);
        }
    }
    if (updateLun) {
        commitErr.clear();
        if (!writeUfsBootLun(sgFd, newLun, &commitErr)) {
            std::string message = "UFS boot LUN commit failed";
            if (!commitErr.empty()) message += ": " + commitErr;
            std::string lunRollbackErr;
            if (!writeUfsBootLun(sgFd, oldLun, &lunRollbackErr) &&
                !lunRollbackErr.empty())
                message += "; UFS boot LUN rollback failed: " + lunRollbackErr;
            if (updateSda) {
                std::string sdaRollbackErr;
                if (!commitGptPair(sdaFd, oldSda, &sdaRollbackErr) &&
                    !sdaRollbackErr.empty())
                    message += "; sda rollback failed: " + sdaRollbackErr;
            }
            std::string sdeRollbackErr;
            if (!commitGptPair(sdeFd, oldSde, &sdeRollbackErr) &&
                !sdeRollbackErr.empty())
                message += "; sde rollback failed: " + sdeRollbackErr;
            return fail(message);
        }
    }
    return true;
}

}  // namespace j706f
