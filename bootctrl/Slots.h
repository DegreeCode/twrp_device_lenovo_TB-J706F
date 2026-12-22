#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <string_view>
#include <zlib.h>

namespace j706f {

// ROW uses 4 KiB logical sectors and 64 entries on the boot UFS LUN.
// Only read the primary GPT header and entry array, never the misc BCB.
constexpr size_t kSector = 4096;
constexpr size_t kEntries = 64;
constexpr size_t kEntry = 128;
using Table = std::array<uint8_t, kSector + kEntries * kEntry>;
constexpr const char* kSuffix[] = {"_a", "_b"};
constexpr uint8_t kActive = 1u << 2;
constexpr uint8_t kSuccessful = 1u << 6;
constexpr uint8_t kUnbootable = 1u << 7;

struct Slots {
    uint32_t current;
    uint32_t active;
    uint8_t flags[2];
};

// Android arm64 and the GPT use little endian.
template <class T>
inline T load(const uint8_t* p) {
    T value;
    std::memcpy(&value, p, sizeof(value));
    return value;
}

inline bool parse(const Table& table, std::string_view suffix, Slots& result) {
    if (suffix != "_a" && suffix != "_b") return false;
    const auto* h = table.data();
    if (std::memcmp(h, "EFI PART", 8) || load<uint32_t>(h + 12) != 92 ||
        load<uint64_t>(h + 24) != 1 || load<uint64_t>(h + 72) != 2 ||
        load<uint32_t>(h + 80) != kEntries || load<uint32_t>(h + 84) != kEntry)
        return false;
    uint8_t header[92];
    std::memcpy(header, h, sizeof(header));
    std::memset(header + 16, 0, 4);
    if (crc32(0, header, sizeof(header)) != load<uint32_t>(h + 16) ||
        crc32(0, h + kSector, kEntries * kEntry) != load<uint32_t>(h + 88))
        return false;

    Slots slots{};
    slots.current = suffix == "_a" ? 0 : 1;
    unsigned found = 0;
    for (size_t i = 0; i < kEntries; ++i) {
        const auto* entry = h + kSector + i * kEntry;
        constexpr uint8_t unused[16] = {};
        if (!std::memcmp(entry, unused, sizeof(unused))) continue;
        for (unsigned slot = 0; slot < 2; ++slot) {
            const auto* name = slot == 0 ? u"boot_a" : u"boot_b";
            if (std::memcmp(entry + 56, name, sizeof(u"boot_a"))) continue;
            if (found & (1u << slot)) return false;
            found |= 1u << slot;
            // Qualcomm A/B flags occupy bits 48..55 of the GPT attributes.
            slots.flags[slot] = entry[54];
        }
    }
    if (found != 3 || !((slots.flags[0] ^ slots.flags[1]) & kActive)) return false;
    slots.active = (slots.flags[0] & kActive) ? 0 : 1;
    result = slots;
    return true;
}
}  // namespace j706f
