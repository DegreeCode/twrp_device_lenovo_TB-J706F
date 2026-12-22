// g++ -std=c++17 tests/boot_slots.cpp -lz -o /tmp/boot_slots && /tmp/boot_slots
#include "../bootctrl/LabGpt.h"
#include <cassert>

using namespace j706f;

template <typename T>
void store(Table& table, size_t offset, T value) {
    std::memcpy(table.data() + offset, &value, sizeof(value));
}

void seal(Table& table) {
    store<uint32_t>(table, 88, crc32(0, table.data() + kSector, kEntries * kEntry));
    store<uint32_t>(table, 16, 0);
    store<uint32_t>(table, 16, crc32(0, table.data(), 92));
}

LabDisk mirror(Table table) {
    store<uint64_t>(table, 32, kLast);
    store<uint64_t>(table, 40, 4);
    store<uint64_t>(table, 48, kLast - 3);
    seal(table);
    LabDisk disk{};
    std::memcpy(disk.data() + kSector, table.data(), table.size());
    store<uint64_t>(table, 24, kLast);
    store<uint64_t>(table, 32, 1);
    store<uint64_t>(table, 72, kLast - 2);
    seal(table);
    std::memcpy(disk.data() + kSector * kLast, table.data(), kSector);
    std::memcpy(disk.data() + kSector * (kLast - 2), table.data() + kSector, 2 * kSector);
    return disk;
}

int main() {
    Table table{};
    Slots slots{};
    std::memcpy(table.data(), "EFI PART", 8);
    store<uint32_t>(table, 12, 92);
    store<uint64_t>(table, 24, 1);
    store<uint64_t>(table, 72, 2);
    store<uint32_t>(table, 80, kEntries);
    store<uint32_t>(table, 84, kEntry);
    constexpr size_t a = kSector + 10 * kEntry;
    constexpr size_t b = kSector + 29 * kEntry;
    table[a] = table[b] = 1;
    std::memcpy(table.data() + a + 56, u"boot_a", sizeof(u"boot_a"));
    std::memcpy(table.data() + b + 56, u"boot_b", sizeof(u"boot_b"));
    table[a + 54] = kActive | kSuccessful;
    table[b + 54] = kUnbootable;
    seal(table);
    assert(parse(table, "_a", slots) && slots.current == 0 && slots.active == 0);
    assert(slots.flags[0] == (kSuccessful | kActive) && slots.flags[1] == kUnbootable);
    assert(parse(table, "_b", slots) && slots.current == 1 && slots.active == 0);
    for (const char* suffix : {"", "a", "_aa", "_c"}) assert(!parse(table, suffix, slots));
    auto blocked = mirror(table);
    auto disk = blocked;
    assert(!selectSlot(disk, "_a", 1, slots) && disk == blocked);
    assert(!selectSlot(disk, "_a", 2, slots) && disk == blocked);
    table[b + 54] = kSuccessful;
    const auto initial = mirror(table);
    disk = initial;
    assert(selectSlot(disk, "_a", 1, slots) && slots.active == 1 && slots.current == 0);
    assert(slots.flags[0] == kSuccessful && slots.flags[1] == (kActive | kSuccessful));
    auto switched = disk;
    assert(selectSlot(disk, "_a", 1, slots) && disk == switched);
    assert(selectSlot(disk, "_b", 0, slots) && disk == initial && slots.current == 1);
    for (size_t offset : {kSector, 2 * kSector, (kLast - 2) * kSector, kLast * kSector}) {
        auto corrupt = initial;
        corrupt[offset] ^= 1;
        disk = corrupt;
        assert(!selectSlot(disk, "_a", 1, slots) && disk == corrupt);
    }
    std::memcpy(disk.data(), initial.data(), (kLast - 2) * kSector);
    std::memcpy(disk.data() + (kLast - 2) * kSector,
                switched.data() + (kLast - 2) * kSector, 3 * kSector);
    assert(!inspect(disk, "_a", slots));  // CRC-valid split brain
    table[b + 54] = kUnbootable;
    table[a + 54] = kSuccessful;
    table[b + 54] = kActive;
    assert(!parse(table, "_a", slots));  // stale entry CRC
    seal(table);
    assert(parse(table, "_a", slots) && slots.current == 0 && slots.active == 1);
    table[16] ^= 1;
    assert(!parse(table, "_a", slots));
    table[a + 54] |= kActive;
    seal(table);
    assert(!parse(table, "_a", slots));  // two active slots
    table[a + 54] = table[b + 54] = 0;
    seal(table);
    assert(!parse(table, "_a", slots));  // no active slot
    table[a + 54] = kActive;
    table[b] = 0;
    seal(table);
    assert(!parse(table, "_a", slots));  // missing B
    table[b] = 1;
    std::memcpy(table.data() + kSector, table.data() + a, kEntry);
    seal(table);
    assert(!parse(table, "_a", slots));  // duplicate A
}
