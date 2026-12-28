// Read-only checks for the single-device F2FS layout used by the ROW kernel.
#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <unistd.h>

namespace j706f::f2fs {

constexpr uint32_t kMagic = 0xf2f52010;
constexpr uint32_t kSegmentBlocks = 512;
using Block = std::array<uint8_t, 4096>;

// On-disk F2FS fields and both supported build targets are little-endian.
template <typename T>
inline T field(const Block& block, size_t offset) {
    T value;
    std::memcpy(&value, block.data() + offset, sizeof(value));
    return value;
}

inline bool readBlock(int fd, uint64_t index, Block& out) {
    return pread(fd, out.data(), out.size(), static_cast<off_t>(index * out.size())) ==
           static_cast<ssize_t>(out.size());
}

// F2FS seeds the reflected CRC with its magic and skips the checksum word.
// With large NAT bitmaps that word can precede the end of the block.
inline bool validChecksum(const Block& block) {
    const uint32_t offset = field<uint32_t>(block, 164);
    if (offset < 192 || offset > block.size() - 4) return false;
    uint32_t crc = kMagic;
    for (size_t i = 0; i < block.size(); ++i) {
        if (i >= offset && i < offset + 4) continue;
        crc ^= block[i];
        for (int bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320U : 0U);
    }
    return crc == field<uint32_t>(block, offset);
}

struct Checkpoint {
    uint64_t version;
    uint32_t flags;
};

inline bool readPack(int fd, uint64_t start, Checkpoint& result) {
    Block first, last;
    if (!readBlock(fd, start, first) || !validChecksum(first)) return false;
    const uint32_t count = field<uint32_t>(first, 136);
    if (count < 2 || count > kSegmentBlocks ||
        !readBlock(fd, start + count - 1, last) || !validChecksum(last)) return false;
    result = {field<uint64_t>(first, 0), field<uint32_t>(first, 132)};
    return result.version == field<uint64_t>(last, 0) &&
           result.flags == field<uint32_t>(last, 132);
}

inline bool cleanSingleDevice(int fd, uint64_t bytes) {
    // Both superblocks must agree, so the kernel cannot select a different
    // checkpoint location or open another device via devs[0].path.
    Block first, second;
    constexpr size_t sb = 1024;
    if (!readBlock(fd, 0, first) || !readBlock(fd, 1, second) ||
        std::memcmp(first.data() + sb, second.data() + sb, first.size() - sb) ||
        field<uint32_t>(first, sb) != kMagic ||
        field<uint32_t>(first, sb + 16) != 12 ||
        field<uint32_t>(first, sb + 20) != 9 || first[sb + 2201] != 0) return false;
    const uint64_t blocks = field<uint64_t>(first, sb + 36);
    const uint64_t start = field<uint32_t>(first, sb + 76);
    if (blocks > bytes / first.size() || start < 2 || start + 2 * kSegmentBlocks > blocks)
        return false;

    Checkpoint a, b;
    if (!readPack(fd, start, a) || !readPack(fd, start + kSegmentBlocks, b)) return false;
    // Match the kernel's wrap-aware ver_after() selection.
    const uint64_t delta = b.version - a.version;
    constexpr uint64_t half = uint64_t{1} << 63;
    if (delta == half || (!delta && a.flags != b.flags)) return false;
    const uint32_t flags = delta && delta < half ? b.flags : a.flags;
    // Permit UMOUNT, COMPACT_SUM, CRC_RECOVERY, NAT_BITS, TRIMMED,
    // NOCRC_RECOVERY and LARGE_NAT_BITMAP only. In particular CP_DISABLED
    // skips the kernel's normal read-only recovery gate.
    constexpr uint32_t allowed = 0x001 | 0x004 | 0x040 | 0x080 | 0x100 | 0x200 | 0x400;
    return (flags & 1) && !(flags & ~allowed);
}

}  // namespace j706f::f2fs
