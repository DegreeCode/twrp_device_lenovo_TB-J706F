"""Host tests for Beta 6-1 controlled Qualcomm UFS A/B slot control."""

from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

HARNESS = r"""
#include <algorithm>
#include <array>
#include <cassert>
#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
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
#include <zlib.h>

#include "UfsSlotControl.h"

enum class FakeMode { kNormal, kIgnoreWrite, kFailRead, kFailWrite };
static FakeMode fakeMode = FakeMode::kNormal;
static uint8_t fakeLun = 1;
static int fakeReadCalls = 0;
static int fakeWriteCalls = 0;

static int fake_ioctl(int fd, unsigned long request, void* arg) {
    if (fd != 77) {
        errno = EBADF;
        return -1;
    }
    if (request != 0x5388UL) {
        errno = ENOTTY;
        return -1;
    }
    auto* data = static_cast<j706f::UfsQueryData*>(arg);
    if (!data || data->idn != 0 || data->buf_size != 32) {
        errno = EINVAL;
        return -1;
    }
    if (data->opcode == 0x03) {
        ++fakeReadCalls;
        if (fakeMode == FakeMode::kFailRead) {
            errno = EIO;
            return -1;
        }
        data->buf_size = 32;
        data->buffer[0] = fakeLun;
        data->buffer[1] = 0;
        data->buffer[2] = 0;
        data->buffer[3] = 0;
        return 0;
    }
    if (data->opcode == 0x04) {
        ++fakeWriteCalls;
        if (fakeMode == FakeMode::kFailWrite) {
            errno = EIO;
            return -1;
        }
        if (data->buffer[0] != 1 && data->buffer[0] != 2) {
            errno = EINVAL;
            return -1;
        }
        if (fakeMode != FakeMode::kIgnoreWrite) fakeLun = data->buffer[0];
        return 0;
    }
    errno = EINVAL;
    return -1;
}

extern "C" int __wrap_ioctl(int fd, unsigned long request, ...) {
    va_list ap;
    va_start(ap, request);
    void* arg = va_arg(ap, void*);
    va_end(ap);
    return fake_ioctl(fd, request, arg);
}

using j706f::GptDiskImage;
using Guid = std::array<uint8_t, 16>;

static constexpr size_t kSector = 4096;
static constexpr uint64_t kSdeSectors = 1048576;
static constexpr uint64_t kSdaSectors = 30119936;

// UEFI mixed-endian bytes for 77036cd4-03d5-42bb-8ed1-37e5a88baa34.
static const Guid kInactiveGuid = {
    0xd4, 0x6c, 0x03, 0x77, 0xd5, 0x03, 0xbb, 0x42,
    0x8e, 0xd1, 0x37, 0xe5, 0xa8, 0x8b, 0xaa, 0x34,
};

static const std::vector<std::string> kSdePairs = {
    "aop", "tz", "hyp", "modem", "bluetooth", "mdtpsecapp", "mdtp",
    "abl", "dsp", "keymaster", "boot", "cmnlib", "cmnlib64", "devcfg",
    "qupfw", "vbmeta", "dtbo", "imagefv", "uefisecapp",
};

static const std::vector<std::string> kSdaPairs = {
    "recovery", "vbmeta_system",
};

static void put32(uint8_t* p, uint32_t v) { std::memcpy(p, &v, sizeof(v)); }
static void put64(uint8_t* p, uint64_t v) { std::memcpy(p, &v, sizeof(v)); }

static Guid makeGuid(uint32_t id) {
    Guid g{};
    g[0] = 0x31;
    g[1] = 0x41;
    g[2] = 0x59;
    g[3] = 0x26;
    g[12] = static_cast<uint8_t>((id >> 24) & 0xff);
    g[13] = static_cast<uint8_t>((id >> 16) & 0xff);
    g[14] = static_cast<uint8_t>((id >> 8) & 0xff);
    g[15] = static_cast<uint8_t>(id & 0xff);
    return g;
}

static std::u16string toU16(const std::string& text) {
    std::u16string out;
    for (char c : text) out.push_back(static_cast<char16_t>(c));
    return out;
}

static void setEntry(std::vector<uint8_t>& entries, size_t index, const Guid& type,
                     const Guid& unique, const std::string& name, uint8_t flag54,
                     uint8_t flag55) {
    uint8_t* e = entries.data() + index * 128;
    std::memset(e, 0, 128);
    std::memcpy(e, type.data(), type.size());
    std::memcpy(e + 16, unique.data(), unique.size());
    put64(e + 32, 4 + index);
    put64(e + 40, 4 + index);
    e[54] = flag54;
    e[55] = flag55;
    const std::u16string wide = toU16(name);
    assert(wide.size() < 36);
    for (size_t i = 0; i < wide.size(); ++i)
        std::memcpy(e + 56 + i * 2, &wide[i], sizeof(char16_t));
}

static void sealImage(GptDiskImage& img, uint64_t diskSectors, uint32_t count,
                      uint64_t backupEntLba, uint64_t firstUsable,
                      uint64_t lastUsable, const Guid& diskGuid) {
    assert(img.primary_entries.size() == size_t(count) * 128);
    img.backup_entries = img.primary_entries;
    img.disk_sectors = diskSectors;
    img.ent_lba_primary = 2;
    img.ent_lba_backup = backupEntLba;
    img.alt_lba = diskSectors - 1;
    img.entry_count = count;
    img.entry_size = 128;
    img.primary_hdr.fill(0);
    img.backup_hdr.fill(0);

    const uint32_t entryCrc = static_cast<uint32_t>(
        crc32(0, img.primary_entries.data(),
              static_cast<uInt>(img.primary_entries.size())));

    uint8_t* p = img.primary_hdr.data();
    std::memcpy(p, "EFI PART", 8);
    put32(p + 8, 0x00010000U);
    put32(p + 12, 92);
    put64(p + 24, 1);
    put64(p + 32, diskSectors - 1);
    put64(p + 40, firstUsable);
    put64(p + 48, lastUsable);
    std::memcpy(p + 56, diskGuid.data(), diskGuid.size());
    put64(p + 72, 2);
    put32(p + 80, count);
    put32(p + 84, 128);
    put32(p + 88, entryCrc);

    uint8_t* b = img.backup_hdr.data();
    std::memcpy(b, "EFI PART", 8);
    put32(b + 8, 0x00010000U);
    put32(b + 12, 92);
    put64(b + 24, diskSectors - 1);
    put64(b + 32, 1);
    put64(b + 40, firstUsable);
    put64(b + 48, lastUsable);
    std::memcpy(b + 56, diskGuid.data(), diskGuid.size());
    put64(b + 72, backupEntLba);
    put32(b + 80, count);
    put32(b + 84, 128);
    put32(b + 88, entryCrc);

    j706f::updateGptHeaderCrc(img.primary_hdr);
    j706f::updateGptHeaderCrc(img.backup_hdr);
}

static void resealEntries(GptDiskImage& img) {
    img.backup_entries = img.primary_entries;
    const uint32_t entryCrc = static_cast<uint32_t>(
        crc32(0, img.primary_entries.data(),
              static_cast<uInt>(img.primary_entries.size())));
    put32(img.primary_hdr.data() + 88, entryCrc);
    put32(img.backup_hdr.data() + 88, entryCrc);
    j706f::updateGptHeaderCrc(img.primary_hdr);
    j706f::updateGptHeaderCrc(img.backup_hdr);
}

static GptDiskImage makeSde() {
    assert(kSdePairs.size() == 19);
    GptDiskImage img;
    const uint32_t count = 64;
    img.primary_entries.assign(size_t(count) * 128, 0);
    size_t index = 0;
    for (size_t i = 0; i < kSdePairs.size(); ++i) {
        uint8_t flag54 = 0x04;
        if (kSdePairs[i] == "boot") flag54 = 0x77;
        else if (kSdePairs[i] == "modem" || kSdePairs[i] == "vbmeta") flag54 = 0x44;
        setEntry(img.primary_entries, index, makeGuid(1 + i),
                 makeGuid(1000 + i), kSdePairs[i] + "_a", flag54, 0x10);
        setEntry(img.primary_entries, index + 1, kInactiveGuid,
                 makeGuid(2000 + i), kSdePairs[i] + "_b", 0x00, 0x10);
        index += 2;
    }
    const char* factory[] = {"devinfo", "dip", "limits", "uefivarstore", "secdata"};
    for (size_t i = 0; i < 5; ++i) {
        setEntry(img.primary_entries, index, makeGuid(3000 + i),
                 makeGuid(4000 + i), factory[i], 0x5A, 0xA5);
        ++index;
    }
    const Guid diskGuid = makeGuid(77);
    sealImage(img, kSdeSectors, count, (kSdeSectors - 1) - 4, 6, kSdeSectors - 7,
              diskGuid);
    return img;
}

static GptDiskImage makeSda() {
    assert(kSdaPairs.size() == 2);
    GptDiskImage img;
    const uint32_t count = 32;
    img.primary_entries.assign(size_t(count) * 128, 0);
    size_t index = 0;
    for (size_t i = 0; i < kSdaPairs.size(); ++i) {
        setEntry(img.primary_entries, index, makeGuid(5000 + i),
                 makeGuid(6000 + i), kSdaPairs[i] + "_a", 0x04, 0x10);
        setEntry(img.primary_entries, index + 1, kInactiveGuid,
                 makeGuid(7000 + i), kSdaPairs[i] + "_b", 0x00, 0x10);
        index += 2;
    }
    const char* factory[] = {"persist", "ssd", "userdata", "metadata", "super"};
    for (size_t i = 0; i < 5; ++i) {
        setEntry(img.primary_entries, index, makeGuid(8000 + i),
                 makeGuid(9000 + i), factory[i], 0x33, 0xCC);
        ++index;
    }
    const Guid diskGuid = makeGuid(88);
    sealImage(img, kSdaSectors, count, (kSdaSectors - 1) - 4, 6, kSdaSectors - 7,
              diskGuid);
    return img;
}

static bool writeAt(int fd, const void* data, size_t length, uint64_t offset) {
    const auto* bytes = static_cast<const uint8_t*>(data);
    size_t done = 0;
    while (done < length) {
        const ssize_t n = pwrite(fd, bytes + done, length - done,
                                 static_cast<off_t>(offset + done));
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

static void writeRawImage(const std::string& path, const GptDiskImage& img) {
    const int fd = open(path.c_str(), O_CREAT | O_RDWR | O_TRUNC, 0600);
    assert(fd >= 0);
    assert(ftruncate(fd, static_cast<off_t>(img.disk_sectors * kSector)) == 0);
    assert(writeAt(fd, img.primary_hdr.data(), kSector, kSector));
    assert(writeAt(fd, img.backup_hdr.data(), kSector, img.alt_lba * kSector));
    assert(writeAt(fd, img.primary_entries.data(), img.primary_entries.size(),
                   img.ent_lba_primary * kSector));
    assert(writeAt(fd, img.backup_entries.data(), img.backup_entries.size(),
                   img.ent_lba_backup * kSector));
    assert(close(fd) == 0);
}

static GptDiskImage readDiskImage(const std::string& path) {
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    assert(fd >= 0);
    GptDiskImage img;
    std::string err;
    const bool ok = j706f::readGptPair(fd, img, &err);
    if (!ok) std::fprintf(stderr, "readGptPair failed: %s\n", err.c_str());
    assert(ok);
    assert(close(fd) == 0);
    return img;
}

static void commitDiskImage(const std::string& path, const GptDiskImage& img) {
    const int fd = open(path.c_str(), O_RDWR | O_CLOEXEC);
    assert(fd >= 0);
    std::string err;
    const bool ok = j706f::commitGptPair(fd, img, &err);
    if (!ok) std::fprintf(stderr, "commitGptPair failed: %s\n", err.c_str());
    assert(ok);
    assert(close(fd) == 0);
}

static bool sameImage(const GptDiskImage& a, const GptDiskImage& b) {
    return a.disk_sectors == b.disk_sectors && a.primary_hdr == b.primary_hdr &&
           a.backup_hdr == b.backup_hdr &&
           a.primary_entries == b.primary_entries &&
           a.backup_entries == b.backup_entries &&
           a.ent_lba_primary == b.ent_lba_primary &&
           a.ent_lba_backup == b.ent_lba_backup && a.alt_lba == b.alt_lba &&
           a.entry_count == b.entry_count && a.entry_size == b.entry_size;
}

static size_t findEntry(const GptDiskImage& img, const std::string& name) {
    const std::u16string wanted = toU16(name);
    for (uint32_t i = 0; i < img.entry_count; ++i) {
        const uint8_t* e = img.primary_entries.data() + size_t(i) * img.entry_size;
        if (!j706f::gptEntryUsed(e)) continue;
        if (j706f::gptEntryName(e) == wanted) return i;
    }
    assert(false);
    return 0;
}

static void checkHeaderCrc(const std::array<uint8_t, kSector>& header) {
    assert(std::memcmp(header.data(), "EFI PART", 8) == 0);
    assert(j706f::load<uint32_t>(header.data() + 12) == 92);
    uint8_t copy[92];
    std::memcpy(copy, header.data(), sizeof(copy));
    std::memset(copy + 16, 0, 4);
    assert(static_cast<uint32_t>(crc32(0, copy, sizeof(copy))) ==
           j706f::load<uint32_t>(header.data() + 16));
}

static void checkEntryCrc(const GptDiskImage& img) {
    const uint32_t crc = static_cast<uint32_t>(
        crc32(0, img.primary_entries.data(),
              static_cast<uInt>(img.primary_entries.size())));
    assert(crc == j706f::load<uint32_t>(img.primary_hdr.data() + 88));
    assert(crc == j706f::load<uint32_t>(img.backup_hdr.data() + 88));
}

static void checkSwitched(const GptDiskImage& orig, const GptDiskImage& next,
                          const std::vector<std::string>& pairs,
                          uint32_t oldActive, uint32_t newActive) {
    assert(oldActive < 2 && newActive < 2 && oldActive != newActive);
    assert(j706f::validateGptPair(next));
    assert(next.primary_entries == next.backup_entries);
    checkHeaderCrc(next.primary_hdr);
    checkHeaderCrc(next.backup_hdr);
    checkEntryCrc(next);
    assert(next.disk_sectors == orig.disk_sectors);
    assert(next.alt_lba == orig.alt_lba);
    assert(next.ent_lba_primary == orig.ent_lba_primary);
    assert(next.ent_lba_backup == orig.ent_lba_backup);
    assert(next.entry_count == orig.entry_count);
    assert(next.entry_size == orig.entry_size);

    std::vector<bool> isAb(orig.entry_count, false);
    for (const std::string& prefix : pairs) {
        const size_t ia = findEntry(orig, prefix + "_a");
        const size_t ib = findEntry(orig, prefix + "_b");
        isAb[ia] = true;
        isAb[ib] = true;
        const size_t oldActiveIndex = oldActive == 0 ? ia : ib;
        const size_t oldInactiveIndex = oldActive == 0 ? ib : ia;
        const size_t newActiveIndex = newActive == 0 ? ia : ib;
        const size_t arrays[2] = {0, 1};
        for (size_t which : arrays) {
            const auto& oEntries =
                which == 0 ? orig.primary_entries : orig.backup_entries;
            const auto& nEntries =
                which == 0 ? next.primary_entries : next.backup_entries;
            const uint8_t* oa = oEntries.data() + ia * 128;
            const uint8_t* ob = oEntries.data() + ib * 128;
            const uint8_t* na = nEntries.data() + ia * 128;
            const uint8_t* nb = nEntries.data() + ib * 128;
            const uint8_t* oldActiveEntry = oEntries.data() + oldActiveIndex * 128;
            const uint8_t* oldInactiveEntry =
                oEntries.data() + oldInactiveIndex * 128;
            const uint8_t* newActiveEntry = nEntries.data() + newActiveIndex * 128;
            const uint8_t* nextOldActiveEntry =
                nEntries.data() + oldActiveIndex * 128;
            assert(std::memcmp(newActiveEntry, oldActiveEntry, 16) == 0);
            assert(std::memcmp(nextOldActiveEntry, oldInactiveEntry, 16) == 0);
            assert(newActiveEntry[54] == 0x3F);
            assert((nextOldActiveEntry[54] & j706f::kActive) == 0);
            assert((nextOldActiveEntry[54] & j706f::kSuccessful) ==
                   (oldActiveEntry[54] & j706f::kSuccessful));
            assert((oa[54] & j706f::kActive) != 0 ||
                   (ob[54] & j706f::kActive) != 0);
            assert(na[55] == oa[55]);
            assert(nb[55] == ob[55]);
            assert(std::memcmp(na + 16, oa + 16, 38) == 0);
            assert(std::memcmp(nb + 16, ob + 16, 38) == 0);
            assert(std::memcmp(na + 56, oa + 56, 72) == 0);
            assert(std::memcmp(nb + 56, ob + 56, 72) == 0);
        }
    }
    for (uint32_t i = 0; i < next.entry_count; ++i) {
        if (isAb[i]) continue;
        const size_t at = size_t(i) * 128;
        assert(std::memcmp(next.primary_entries.data() + at,
                           orig.primary_entries.data() + at, 128) == 0);
        assert(std::memcmp(next.backup_entries.data() + at,
                           orig.backup_entries.data() + at, 128) == 0);
    }
}

int main(int argc, char** argv) {
    assert(argc == 2);
    const std::string base = argv[1];
    const std::string sdePath = base + "/sde.img";
    const std::string sdaPath = base + "/sda.img";

    const GptDiskImage sdeBase = makeSde();
    const GptDiskImage sdaBase = makeSda();
    assert(sdeBase.ent_lba_primary == 2);
    assert(sdeBase.ent_lba_backup == (kSdeSectors - 1) - 4);
    assert(sdeBase.disk_sectors == kSdeSectors);
    assert(sdeBase.entry_count == 64 && sdeBase.entry_size == 128);
    assert(sdaBase.ent_lba_primary == 2);
    assert(sdaBase.ent_lba_backup == (kSdaSectors - 1) - 4);
    assert(sdaBase.disk_sectors == kSdaSectors);
    assert(sdaBase.entry_count == 32 && sdaBase.entry_size == 128);
    assert(j706f::validateGptPair(sdeBase));
    assert(j706f::validateGptPair(sdaBase));

    j706f::Slots slots{};
    std::string err;
    assert(j706f::inspectBootSlots(sdeBase, "_a", slots, &err));
    assert(slots.current == 0 && slots.active == 0);
    assert(slots.flags[0] == 0x77 && slots.flags[1] == 0x00);
    assert(j706f::inspectBootSlots(sdeBase, "_b", slots, &err));
    assert(slots.current == 1 && slots.active == 0);
    assert(!j706f::inspectBootSlots(sdaBase, "_a", slots, &err));

    writeRawImage(sdePath, sdeBase);
    writeRawImage(sdaPath, sdaBase);

    GptDiskImage sdeLoaded = readDiskImage(sdePath);
    GptDiskImage sdaLoaded = readDiskImage(sdaPath);
    assert(sameImage(sdeLoaded, sdeBase));
    assert(sameImage(sdaLoaded, sdaBase));
    assert(j706f::validateGptPair(sdeLoaded));
    assert(j706f::validateGptPair(sdaLoaded));
    assert(j706f::inspectBootSlots(sdeLoaded, "_a", slots, &err));
    assert(slots.current == 0 && slots.active == 0);

    // Already active is a zero-mutation no-op.
    GptDiskImage unchanged;
    assert(j706f::planSlotSwitch(sdeLoaded, 0, true, unchanged, &err) ==
           j706f::SwitchPlanStatus::kAlreadyActive);
    assert(sameImage(unchanged, sdeLoaded));
    assert(j706f::planSlotSwitch(sdaLoaded, 0, false, unchanged, &err) ==
           j706f::SwitchPlanStatus::kAlreadyActive);
    assert(sameImage(unchanged, sdaLoaded));
    assert(j706f::planSlotSwitch(sdeLoaded, 2, true, unchanged, &err) ==
           j706f::SwitchPlanStatus::kError);
    assert(j706f::planSlotSwitch(sdaLoaded, 1, true, unchanged, &err) ==
           j706f::SwitchPlanStatus::kError);

    // Unbootable target rejection.
    {
        GptDiskImage bad = sdeBase;
        const size_t ib = findEntry(bad, "boot_b");
        bad.primary_entries[ib * 128 + 54] |= j706f::kUnbootable;
        resealEntries(bad);
        assert(j706f::validateGptPair(bad));
        err.clear();
        assert(j706f::planSlotSwitch(bad, 1, true, unchanged, &err) ==
               j706f::SwitchPlanStatus::kError);
        assert(!err.empty());
    }

    // Missing A/B partner.
    {
        GptDiskImage bad = sdeBase;
        const size_t ib = findEntry(bad, "boot_b");
        std::memset(bad.primary_entries.data() + ib * 128, 0, 128);
        resealEntries(bad);
        assert(j706f::validateGptPair(bad));
        assert(!j706f::inspectBootSlots(bad, "_a", slots, &err));
        assert(j706f::planSlotSwitch(bad, 1, false, unchanged, &err) ==
               j706f::SwitchPlanStatus::kError);
        bad = sdeBase;
        const size_t ia = findEntry(bad, "tz_a");
        std::memset(bad.primary_entries.data() + ia * 128, 0, 128);
        resealEntries(bad);
        assert(j706f::validateGptPair(bad));
        assert(j706f::planSlotSwitch(bad, 1, true, unchanged, &err) ==
               j706f::SwitchPlanStatus::kError);
    }

    // Both active, neither active, and disagreeing pairs.
    {
        GptDiskImage bad = sdeBase;
        const size_t ia = findEntry(bad, "boot_a");
        const size_t ib = findEntry(bad, "boot_b");
        bad.primary_entries[ia * 128 + 54] |= j706f::kActive;
        bad.primary_entries[ib * 128 + 54] |= j706f::kActive;
        resealEntries(bad);
        assert(j706f::validateGptPair(bad));
        assert(!j706f::inspectBootSlots(bad, "_a", slots, &err));
        assert(j706f::planSlotSwitch(bad, 1, true, unchanged, &err) ==
               j706f::SwitchPlanStatus::kError);

        bad = sdeBase;
        bad.primary_entries[ia * 128 + 54] &= static_cast<uint8_t>(~j706f::kActive);
        bad.primary_entries[ib * 128 + 54] &= static_cast<uint8_t>(~j706f::kActive);
        resealEntries(bad);
        assert(j706f::validateGptPair(bad));
        assert(!j706f::inspectBootSlots(bad, "_a", slots, &err));
        assert(j706f::planSlotSwitch(bad, 1, true, unchanged, &err) ==
               j706f::SwitchPlanStatus::kError);

        bad = sdeBase;
        bad.primary_entries[ia * 128 + 54] &= static_cast<uint8_t>(~j706f::kActive);
        bad.primary_entries[ib * 128 + 54] |= j706f::kActive;
        resealEntries(bad);
        assert(j706f::validateGptPair(bad));
        assert(j706f::planSlotSwitch(bad, 0, true, unchanged, &err) ==
               j706f::SwitchPlanStatus::kError);
    }

    // Corrupted CRCs and entry-array mismatch.
    {
        GptDiskImage bad = sdeBase;
        bad.primary_hdr[16] ^= 1;
        assert(!j706f::validateGptPair(bad, &err));
        assert(j706f::planSlotSwitch(bad, 1, true, unchanged, &err) ==
               j706f::SwitchPlanStatus::kError);
        bad = sdeBase;
        bad.backup_hdr[16] ^= 1;
        assert(!j706f::validateGptPair(bad, &err));
        bad = sdeBase;
        bad.primary_hdr[88] ^= 1;
        assert(!j706f::validateGptPair(bad, &err));
        bad = sdeBase;
        bad.primary_entries[0] ^= 1;
        assert(!j706f::validateGptPair(bad, &err));
        bad = sdeBase;
        const size_t last = bad.backup_entries.size() - 1;
        bad.backup_entries[last] ^= 1;
        const uint32_t backupCrc = static_cast<uint32_t>(
            crc32(0, bad.backup_entries.data(),
                  static_cast<uInt>(bad.backup_entries.size())));
        put32(bad.backup_hdr.data() + 88, backupCrc);
        j706f::updateGptHeaderCrc(bad.backup_hdr);
        assert(!j706f::validateGptPair(bad, &err));
        assert(j706f::planSlotSwitch(bad, 1, false, unchanged, &err) ==
               j706f::SwitchPlanStatus::kError);
    }

    // Bad backup LBA (overlap usable area and beyond backup header).
    {
        GptDiskImage bad = sdeBase;
        bad.ent_lba_backup = kSdeSectors - 7;
        put64(bad.backup_hdr.data() + 72, kSdeSectors - 7);
        j706f::updateGptHeaderCrc(bad.backup_hdr);
        assert(!j706f::validateGptPair(bad, &err));
        bad = sdeBase;
        bad.ent_lba_backup = kSdeSectors - 2;
        put64(bad.backup_hdr.data() + 72, kSdeSectors - 2);
        j706f::updateGptHeaderCrc(bad.backup_hdr);
        assert(!j706f::validateGptPair(bad, &err));
        bad = sdeBase;
        put64(bad.backup_hdr.data() + 32, 2);
        j706f::updateGptHeaderCrc(bad.backup_hdr);
        assert(!j706f::validateGptPair(bad, &err));
    }

    // Full A -> B and B -> A round trip on real sparse temp files.
    GptDiskImage sdeNext;
    assert(j706f::planSlotSwitch(sdeLoaded, 1, true, sdeNext, &err) ==
           j706f::SwitchPlanStatus::kReady);
    checkSwitched(sdeLoaded, sdeNext, kSdePairs, 0, 1);
    assert(j706f::inspectBootSlots(sdeNext, "_a", slots, &err));
    assert(slots.current == 0 && slots.active == 1);
    assert(slots.flags[0] == 0x73 && slots.flags[1] == 0x3F);

    GptDiskImage sdaNext;
    assert(j706f::planSlotSwitch(sdaLoaded, 1, false, sdaNext, &err) ==
           j706f::SwitchPlanStatus::kReady);
    checkSwitched(sdaLoaded, sdaNext, kSdaPairs, 0, 1);

    commitDiskImage(sdePath, sdeNext);
    commitDiskImage(sdaPath, sdaNext);
    GptDiskImage sdeRead = readDiskImage(sdePath);
    GptDiskImage sdaRead = readDiskImage(sdaPath);
    assert(sameImage(sdeRead, sdeNext));
    assert(sameImage(sdaRead, sdaNext));
    assert(j706f::validateGptPair(sdeRead) && j706f::validateGptPair(sdaRead));

    GptDiskImage sdeBack;
    assert(j706f::planSlotSwitch(sdeRead, 0, true, sdeBack, &err) ==
           j706f::SwitchPlanStatus::kReady);
    checkSwitched(sdeRead, sdeBack, kSdePairs, 1, 0);
    assert(j706f::inspectBootSlots(sdeBack, "_a", slots, &err));
    assert(slots.current == 0 && slots.active == 0);
    assert(slots.flags[0] == 0x3F && slots.flags[1] == 0x3B);
    for (const std::string& prefix : kSdePairs) {
        const size_t ia = findEntry(sdeBase, prefix + "_a");
        const size_t ib = findEntry(sdeBase, prefix + "_b");
        assert(std::memcmp(sdeBack.primary_entries.data() + ia * 128,
                           sdeBase.primary_entries.data() + ia * 128, 16) == 0);
        assert(std::memcmp(sdeBack.primary_entries.data() + ib * 128,
                           sdeBase.primary_entries.data() + ib * 128, 16) == 0);
    }
    GptDiskImage sdaBack;
    assert(j706f::planSlotSwitch(sdaRead, 0, false, sdaBack, &err) ==
           j706f::SwitchPlanStatus::kReady);
    checkSwitched(sdaRead, sdaBack, kSdaPairs, 1, 0);

    commitDiskImage(sdePath, sdeBack);
    commitDiskImage(sdaPath, sdaBack);
    sdeRead = readDiskImage(sdePath);
    sdaRead = readDiskImage(sdaPath);
    assert(sameImage(sdeRead, sdeBack));
    assert(sameImage(sdaRead, sdaBack));
    assert(j706f::validateGptPair(sdeRead) && j706f::validateGptPair(sdaRead));

    // Invalid images are rejected by commitGptPair.
    {
        GptDiskImage bad = sdeBase;
        bad.primary_hdr[16] ^= 1;
        const int fd = open(sdePath.c_str(), O_RDWR | O_CLOEXEC);
        assert(fd >= 0);
        assert(!j706f::commitGptPair(fd, bad, &err));
        assert(close(fd) == 0);
    }

    // Mocked Qualcomm UFS_IOCTL_QUERY READ/WRITE helpers.
    uint8_t lun = 0;
    fakeMode = FakeMode::kNormal;
    fakeLun = 1;
    fakeReadCalls = 0;
    fakeWriteCalls = 0;
    assert(j706f::readUfsBootLun(77, lun, &err) && lun == 1);
    fakeLun = 2;
    assert(j706f::readUfsBootLun(77, lun, &err) && lun == 2);
    fakeLun = 1;
    assert(j706f::writeUfsBootLun(77, 2, &err));
    assert(fakeLun == 2 && fakeWriteCalls == 1 && fakeReadCalls == 3);
    assert(j706f::writeUfsBootLun(77, 1, &err));
    assert(fakeLun == 1 && fakeWriteCalls == 2);
    assert(!j706f::writeUfsBootLun(77, 0, &err));
    assert(!j706f::writeUfsBootLun(77, 3, &err));
    fakeLun = 2;
    fakeMode = FakeMode::kIgnoreWrite;
    err.clear();
    assert(!j706f::writeUfsBootLun(77, 1, &err));
    assert(err.find("mismatch") != std::string::npos);
    fakeMode = FakeMode::kFailRead;
    assert(!j706f::readUfsBootLun(77, lun, &err));
    fakeMode = FakeMode::kFailWrite;
    fakeLun = 1;
    assert(!j706f::writeUfsBootLun(77, 2, &err));
    fakeMode = FakeMode::kNormal;
    assert(j706f::findUfsScsiGenericNode("").empty());
    assert(j706f::findUfsScsiGenericNode(nullptr).empty());
    return 0;
}
"""


class Beta6BootControlTest(unittest.TestCase):
    def test_host_gpt_and_ufs_harness(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "beta6_bootctrl_test"
            subprocess.run(
                ["g++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                 "-I", str(ROOT / "bootctrl"),
                 "-x", "c++", "-", "-lz", "-Wl,--wrap=ioctl", "-o", str(binary)],
                input=HARNESS, text=True, check=True,
            )
            subprocess.run([str(binary), tmp], check=True)

    def test_version_verifier_and_build_inputs(self):
        board = (ROOT / "BoardConfig.mk").read_text()
        device_version = re.search(r"TW_DEVICE_VERSION := J706F-beta6-(\d+)", board)
        self.assertIsNotNone(device_version)
        self.assertGreaterEqual(int(device_version.group(1)), 1)

        verifier = (ROOT / "verify_source.py").read_text()
        choice_line = next(
            line for line in verifier.splitlines()
            if "parser.add_argument('--version'" in line
        )
        self.assertIn("'beta6-1'", choice_line)
        default_version = re.search(r"default='beta6-(\d+)'", choice_line)
        self.assertIsNotNone(default_version)
        self.assertGreaterEqual(int(default_version.group(1)), 1)
        self.assertIn(
            'beta6 = int(args.version.rsplit("-", 1)[1]) if args.version.startswith("beta6-") else 0',
            verifier,
        )
        self.assertIn(
            'if beta6 >= 1:\n        beta5 = 2',
            verifier,
        )
        lines = verifier.splitlines()
        beta6_index = next(
            i for i, line in enumerate(lines)
            if line.strip() == "if beta6 >= 1:"
            and i > next(j for j, l in enumerate(lines) if l.strip() == "if beta5 >= 2:")
        )
        block = []
        for line in lines[beta6_index + 1:]:
            if line.strip() and len(line) - len(line.lstrip()) <= 4:
                break
            block.append(line)
        beta6_block = "\n".join(block)
        self.assertIn('tools += ("j706f-bootctl",)', beta6_block)
        self.assertIn("b'J706F: target slot not populated'", beta6_block)
        self.assertIn("b'J706F: switched active slot to '", beta6_block)
        self.assertIn("BOOT_HAL", beta6_block)

        android_mk = (ROOT / "bootctrl/Android.mk").read_text()
        self.assertIn("LOCAL_MODULE := j706f-bootctl", android_mk)
        self.assertIn("LOCAL_SRC_FILES := BootCtlTool.cpp", android_mk)
        self.assertIn(
            "LOCAL_MODULE_PATH := $(TARGET_RECOVERY_ROOT_OUT)/system/bin",
            android_mk,
        )
        module_block = android_mk.split("LOCAL_MODULE := j706f-bootctl", 1)[1]
        module_block = module_block.split("include $(BUILD_EXECUTABLE)", 1)[0]
        self.assertIn("-Wall -Wextra -Werror -std=c++17", module_block)
        self.assertIn("liblp", module_block)

        product = (ROOT / "twrp_J706F.mk").read_text()
        self.assertRegex(
            product,
            r"PRODUCT_PACKAGES\s*\+?=.*\bj706f-bootctl\b",
        )


if __name__ == "__main__":
    unittest.main()
