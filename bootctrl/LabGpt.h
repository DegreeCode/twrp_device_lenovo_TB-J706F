#pragma once

#include "Slots.h"

namespace j706f {

// Fixed geometry for the diskless guest. This is a model of the boot
// attributes only. It must never be serialized to a UFS device.
constexpr size_t kLast = 15;
using LabDisk = std::array<uint8_t, (kLast + 1) * kSector>;

inline bool inspect(const LabDisk& disk, std::string_view suffix, Slots& slots) {
    Table primary{}, backup{};
    const auto* p = disk.data() + kSector;
    const auto* b = disk.data() + kLast * kSector;
    std::memcpy(primary.data(), p, primary.size());
    std::memcpy(backup.data(), b, kSector);
    std::memcpy(backup.data() + kSector, b - 2 * kSector, 2 * kSector);
    Slots other{};
    if (!parse(backup, suffix, other, kLast) || !parse(primary, suffix, slots) ||
        load<uint64_t>(p + 32) != kLast || load<uint64_t>(b + 32) != 1 ||
        load<uint64_t>(p + 40) != 4 || load<uint64_t>(p + 48) != kLast - 3 ||
        std::memcmp(p + 40, b + 40, 32) ||
        std::memcmp(p + kSector, b - 2 * kSector, 2 * kSector)) return false;
    return true;
}

inline void put32(uint8_t* p, uint32_t value) {
    std::memcpy(p, &value, sizeof(value));
}

inline bool selectSlot(LabDisk& disk, std::string_view suffix, uint32_t target, Slots& next) {
    Slots old{};
    if (target >= 2 || !inspect(disk, suffix, old) || (old.flags[target] & kUnbootable))
        return false;
    auto* entries = disk.data() + 2 * kSector;
    for (size_t i = 0; i < kEntries; ++i) {
        auto* e = entries + i * kEntry;
        constexpr uint8_t empty[16]{};
        if (!std::memcmp(e, empty, sizeof(empty))) continue;
        for (unsigned s = 0; s < 2; ++s) {
            if (!std::memcmp(e + 56, s ? u"boot_b" : u"boot_a", sizeof(u"boot_a")))
                e[54] = (e[54] & ~kActive) | (s == target ? kActive : 0);
        }
    }
    std::memcpy(disk.data() + (kLast - 2) * kSector, entries, 2 * kSector);
    for (size_t sector : {kLast, size_t{1}}) {
        auto* h = disk.data() + sector * kSector;
        put32(h + 88, crc32(0, entries, 2 * kSector));
        put32(h + 16, 0);
        put32(h + 16, crc32(0, h, 92));
    }
    return inspect(disk, suffix, next) && next.active == target;
}
}  // namespace j706f
