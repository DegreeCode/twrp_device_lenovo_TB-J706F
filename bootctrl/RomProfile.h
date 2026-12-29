// Pure C++17 multi-firmware / ROM security profile detection for TB-J706F.
// Standard POSIX/STL only so it can build on host and Android.
#ifndef J706F_ROM_PROFILE_H
#define J706F_ROM_PROFILE_H

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <utility>
#include <vector>

struct RomProfileResult {
    std::string profile_id = "unknown";
    std::string pin_mode = "denied";
    std::string pin_file;
    std::string vendor_device;
    std::string vendor_incremental;
    std::string vendor_release;
    std::string vendor_patchlevel;
    std::string vendor_type;
    int vendor_sdk = 0;
    std::string hal_keymaster = "unknown";
    std::string hal_gatekeeper = "unknown";
    std::string fstab_source;
    std::string data_fs = "unknown";
    std::string data_mount_opts;
    std::string fileencryption;
    std::string metadata_encryption = "none";
    bool elf_verified = false;
    bool unlock_supported = false;
    std::string reason;
};

namespace j706f_rom_profile_detail {

inline std::string trim(const std::string& value) {
    size_t begin = 0;
    while (begin < value.size() &&
           std::isspace(static_cast<unsigned char>(value[begin]))) {
        ++begin;
    }
    size_t end = value.size();
    while (end > begin &&
           std::isspace(static_cast<unsigned char>(value[end - 1]))) {
        --end;
    }
    return value.substr(begin, end - begin);
}

inline std::string toLower(std::string value) {
    for (char& c : value) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return value;
}

inline bool startsWith(const std::string& value, const std::string& prefix) {
    return value.size() >= prefix.size() &&
           value.compare(0, prefix.size(), prefix) == 0;
}

inline bool containsCI(const std::string& value, const std::string& needle) {
    return toLower(value).find(toLower(needle)) != std::string::npos;
}

inline constexpr size_t kMaxTextFileBytes = 2 * 1024 * 1024;

inline bool readTextFile(const std::string& path, std::string& out) {
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return false;
    }
    if (st.st_size < 0 ||
        static_cast<uint64_t>(st.st_size) > kMaxTextFileBytes) {
        close(fd);
        out.clear();
        return false;
    }
    out.clear();
    char buf[4096];
    for (;;) {
        const ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            out.clear();
            return false;
        }
        if (n == 0) break;
        if (out.size() + static_cast<size_t>(n) > kMaxTextFileBytes) {
            close(fd);
            out.clear();
            return false;
        }
        out.append(buf, static_cast<size_t>(n));
    }
    close(fd);
    return true;
}

using PropMap = std::vector<std::pair<std::string, std::string>>;

inline PropMap parseProperties(const std::string& text) {
    PropMap props;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t end = text.find('\n', pos);
        if (end == std::string::npos) end = text.size();
        std::string line = text.substr(pos, end - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const std::string cleaned = trim(line);
        if (!cleaned.empty() && cleaned[0] != '#') {
            const size_t eq = cleaned.find('=');
            if (eq != std::string::npos) {
                const std::string key = trim(cleaned.substr(0, eq));
                const std::string value = trim(cleaned.substr(eq + 1));
                if (!key.empty()) props.emplace_back(key, value);
            }
        }
        if (end == text.size()) break;
        pos = end + 1;
    }
    return props;
}

inline std::string propValue(const PropMap& props, const std::string& key) {
    std::string value;
    for (const auto& item : props) {
        if (item.first == key) value = item.second;
    }
    return value;
}

inline bool parseDecimalInt(const std::string& text, int& out) {
    if (text.empty()) return false;
    long value = 0;
    for (char c : text) {
        if (c < '0' || c > '9') return false;
        value = value * 10 + (c - '0');
        if (value > 1000000L) return false;
    }
    out = static_cast<int>(value);
    return true;
}

inline std::vector<std::string> splitWhitespace(const std::string& line) {
    std::vector<std::string> fields;
    size_t pos = 0;
    while (pos < line.size()) {
        while (pos < line.size() &&
               std::isspace(static_cast<unsigned char>(line[pos]))) {
            ++pos;
        }
        if (pos >= line.size()) break;
        size_t end = pos;
        while (end < line.size() &&
               !std::isspace(static_cast<unsigned char>(line[end]))) {
            ++end;
        }
        fields.push_back(line.substr(pos, end - pos));
        pos = end;
    }
    return fields;
}

inline std::vector<std::string> splitComma(const std::string& value) {
    std::vector<std::string> tokens;
    size_t pos = 0;
    while (pos <= value.size()) {
        size_t comma = value.find(',', pos);
        if (comma == std::string::npos) comma = value.size();
        tokens.push_back(trim(value.substr(pos, comma - pos)));
        if (comma == value.size()) break;
        pos = comma + 1;
    }
    return tokens;
}

inline void parseFstabData(const std::string& text, RomProfileResult& result,
                           bool& foundData) {
    foundData = false;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t end = text.find('\n', pos);
        if (end == std::string::npos) end = text.size();
        std::string line = text.substr(pos, end - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const size_t hash = line.find('#');
        if (hash != std::string::npos) line = line.substr(0, hash);
        const auto fields = splitWhitespace(line);
        if (fields.size() >= 4 && fields[1] == "/data") {
            foundData = true;
            bool inlinecrypt = false;
            const std::string fs = fields[2];
            const std::string filePrefix = "fileencryption=";
            const std::string metaPrefix = "metadata_encryption=";
            for (size_t i = 3; i < fields.size(); ++i) {
                for (const std::string& token : splitComma(fields[i])) {
                    if (token.empty()) continue;
                    if (token == "inlinecrypt") {
                        inlinecrypt = true;
                    } else if (startsWith(token, filePrefix)) {
                        result.fileencryption = token.substr(filePrefix.size());
                    } else if (startsWith(token, metaPrefix)) {
                        result.metadata_encryption = token.substr(metaPrefix.size());
                    }
                }
            }
            if (fs == "f2fs" || fs == "ext4") {
                result.data_fs = fs;
                if (fs == "f2fs") {
                    result.data_mount_opts = inlinecrypt
                        ? "ro,inlinecrypt,nodiscard,background_gc=off"
                        : "ro,nodiscard,background_gc=off";
                } else {
                    result.data_mount_opts = "ro,noload";
                }
            } else {
                result.data_fs = "unknown";
                result.data_mount_opts.clear();
            }
            break;
        }
        if (end == text.size()) break;
        pos = end + 1;
    }
}

inline std::string stripXmlComments(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    size_t pos = 0;
    while (pos < input.size()) {
        if (pos + 4 <= input.size() && input.compare(pos, 4, "<!--") == 0) {
            const size_t end = input.find("-->", pos + 4);
            if (end == std::string::npos) break;
            pos = end + 3;
        } else {
            out.push_back(input[pos]);
            ++pos;
        }
    }
    return out;
}

inline bool parseXmlAttr(const std::string& tag, const std::string& wanted,
                         std::string& out) {
    size_t i = 0;
    while (i < tag.size() && !std::isspace(static_cast<unsigned char>(tag[i])) &&
           tag[i] != '>') {
        ++i;
    }
    while (i < tag.size()) {
        while (i < tag.size() &&
               std::isspace(static_cast<unsigned char>(tag[i]))) {
            ++i;
        }
        if (i >= tag.size() || tag[i] == '>' || tag[i] == '/') break;
        const size_t nameStart = i;
        while (i < tag.size() &&
               !std::isspace(static_cast<unsigned char>(tag[i])) &&
               tag[i] != '=' && tag[i] != '>' && tag[i] != '/') {
            ++i;
        }
        const std::string name = tag.substr(nameStart, i - nameStart);
        while (i < tag.size() &&
               std::isspace(static_cast<unsigned char>(tag[i]))) {
            ++i;
        }
        if (i >= tag.size() || tag[i] != '=') continue;
        ++i;
        while (i < tag.size() &&
               std::isspace(static_cast<unsigned char>(tag[i]))) {
            ++i;
        }
        if (i >= tag.size()) break;
        const char quote = tag[i];
        if (quote != '"' && quote != '\'') continue;
        ++i;
        const size_t valueStart = i;
        while (i < tag.size() && tag[i] != quote) ++i;
        const std::string value = tag.substr(valueStart, i - valueStart);
        if (name == wanted) {
            out = value;
            return true;
        }
        if (i < tag.size()) ++i;
    }
    return false;
}

inline std::vector<std::string> extractXmlTags(const std::string& xml,
                                               const std::string& tag) {
    std::vector<std::string> result;
    const std::string openTag = "<" + tag;
    const std::string closeTag = "</" + tag + ">";
    size_t pos = 0;
    while ((pos = xml.find(openTag, pos)) != std::string::npos) {
        const size_t after = pos + openTag.size();
        if (after < xml.size()) {
            const unsigned char c = static_cast<unsigned char>(xml[after]);
            if (!(c == '>' || c == '/' || std::isspace(c))) {
                pos = after;
                continue;
            }
        }
        const size_t gt = xml.find('>', after);
        // An explicit empty or unterminated declaration must not fall back
        // to a different tag that happens to contain a supported version.
        if (gt != std::string::npos && xml[gt - 1] == '/') {
            result.emplace_back();
            pos = gt + 1;
            continue;
        }
        const size_t end = gt == std::string::npos ? gt : xml.find(closeTag, gt + 1);
        if (end == std::string::npos) {
            result.emplace_back();
            break;
        }
        result.push_back(trim(xml.substr(gt + 1, end - gt - 1)));
        pos = end + closeTag.size();
    }
    return result;
}

// A default service must resolve to one version across the main manifest and
// its fragments. Never let a later declaration mask a mismatch.
struct HidlService {
    std::string version;
    bool invalid = false;

    void addVersion(const std::string& value) {
        if (value.empty() || (!version.empty() && version != value)) invalid = true;
        else version = value;
    }

    void addBlock(const std::string& block, const std::string& interfaceName) {
        const auto versions = extractXmlTags(block, "version");
        const auto fqnames = extractXmlTags(block, "fqname");
        if (versions.empty() && fqnames.empty()) invalid = true;

        // Legacy manifests may specify just <version>. If an interface is
        // declared, its name and instance must belong to the same element.
        const auto interfaces = extractXmlTags(block, "interface");
        if (extractXmlTags(block, "instance").size() != interfaces.size()) invalid = true;
        for (const auto& iface : interfaces) {
            const auto names = extractXmlTags(iface, "name");
            const auto instances = extractXmlTags(iface, "instance");
            if (names.size() != 1 || names.front() != interfaceName ||
                instances.size() != 1 || instances.front() != "default") {
                invalid = true;
            }
        }
        for (const auto& declared : versions) addVersion(declared);
        const std::string suffix = "::" + interfaceName + "/default";
        for (const auto& fqname : fqnames) {
            const size_t sep = fqname.find("::");
            if (sep == std::string::npos || fqname.front() != '@' ||
                fqname.compare(sep, std::string::npos, suffix) != 0) {
                invalid = true;
                continue;
            }
            addVersion(fqname.substr(1, sep - 1));
        }
    }

    bool matches(const char* expected) const {
        return !invalid && version == expected;
    }
};

struct SecurityHals {
    HidlService keymaster;
    HidlService gatekeeper;
    bool keymintAidl = false;
    bool gatekeeperAidl = false;
};

inline void processHalBlock(const std::string& openTag, const std::string& block,
                            SecurityHals& hals) {
    std::string format;
    parseXmlAttr(openTag, "format", format);
    format = toLower(trim(format));
    const auto names = extractXmlTags(block, "name");
    if (names.empty()) return;
    const auto& name = names.front();
    if (name == "android.hardware.security.keymint") {
        if (format == "aidl" || format.empty()) hals.keymintAidl = true;
    } else if (name == "android.hardware.gatekeeper" && format == "aidl") {
        hals.gatekeeperAidl = true;
    } else if (format.empty() || format == "hidl") {
        if (name == "android.hardware.keymaster")
            hals.keymaster.addBlock(block, "IKeymasterDevice");
        else if (name == "android.hardware.gatekeeper")
            hals.gatekeeper.addBlock(block, "IGatekeeper");
    }
}

inline void processVintfContent(const std::string& raw, SecurityHals& hals) {
    const std::string content = stripXmlComments(raw);
    size_t pos = 0;
    while (true) {
        const size_t open = content.find("<hal", pos);
        if (open == std::string::npos) break;
        const size_t after = open + 4;
        if (after >= content.size()) break;
        const unsigned char c = static_cast<unsigned char>(content[after]);
        if (!(content[after] == '>' || content[after] == '/' ||
              std::isspace(c))) {
            pos = after;
            continue;
        }
        const size_t gt = content.find('>', after);
        if (gt == std::string::npos) break;
        const std::string openTag = content.substr(open, gt - open + 1);
        size_t k = openTag.size() > 0 ? openTag.size() - 1 : 0;
        while (k > 0 &&
               std::isspace(static_cast<unsigned char>(openTag[k - 1]))) {
            --k;
        }
        if (k > 0 && openTag[k - 1] == '/') {
            pos = gt + 1;
            continue;
        }
        const size_t close = content.find("</hal>", gt + 1);
        if (close == std::string::npos) break;
        processHalBlock(openTag, content.substr(gt + 1, close - gt - 1), hals);
        pos = close + 6;
    }
}

}  // namespace j706f_rom_profile_detail

inline bool verifyArm64ElfUnderRoot(const std::string& vendor_root,
                                    const std::string& rel_path,
                                    std::string* err = nullptr) {
    using namespace j706f_rom_profile_detail;
    auto fail = [err](const std::string& message) {
        if (err) *err = message;
        return false;
    };
    if (vendor_root.empty() || rel_path.empty()) {
        return fail("empty path");
    }
    if (rel_path[0] == '/') return fail("absolute path rejected");
    size_t pos = 0;
    while (pos <= rel_path.size()) {
        const size_t slash = rel_path.find('/', pos);
        const std::string part = rel_path.substr(
            pos, slash == std::string::npos ? std::string::npos : slash - pos);
        if (part == "..") return fail("path traversal rejected");
        if (slash == std::string::npos) break;
        pos = slash + 1;
    }
    char rootBuffer[PATH_MAX];
    if (!realpath(vendor_root.c_str(), rootBuffer)) {
        return fail("vendor root resolution failed");
    }
    std::string root(rootBuffer);
    while (root.size() > 1 && root.back() == '/') root.pop_back();
    std::string candidate = vendor_root;
    if (!candidate.empty() && candidate.back() != '/') candidate += '/';
    candidate += rel_path;
    struct stat lst {};
    if (lstat(candidate.c_str(), &lst) != 0) {
        return fail("missing file: " + rel_path);
    }
    if (!S_ISREG(lst.st_mode) && !S_ISLNK(lst.st_mode)) {
        return fail("not a regular file: " + rel_path);
    }
    char resolved[PATH_MAX];
    if (!realpath(candidate.c_str(), resolved)) {
        return fail("unresolvable path: " + rel_path);
    }
    const std::string target(resolved);
    bool inside = false;
    if (root == "/") {
        inside = target.size() > 1 && target[0] == '/';
    } else {
        inside = target.size() > root.size() + 1 &&
                 target.compare(0, root.size(), root) == 0 &&
                 target[root.size()] == '/';
    }
    if (!inside) return fail("path escapes vendor root: " + rel_path);
    struct stat st {};
    if (stat(target.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
        return fail("not a regular file: " + rel_path);
    }
    if ((st.st_mode & S_IWOTH) != 0) {
        return fail("world-writable file: " + rel_path);
    }
    if (st.st_size < 64) return fail("short ELF header: " + rel_path);
    const int fd = open(target.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return fail("cannot open file: " + rel_path);
    unsigned char header[64];
    size_t got = 0;
    while (got < sizeof(header)) {
        const ssize_t n = read(fd, header + got, sizeof(header) - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return fail("cannot read ELF header: " + rel_path);
        }
        if (n == 0) break;
        got += static_cast<size_t>(n);
    }
    close(fd);
    if (got != sizeof(header)) {
        return fail("short ELF header: " + rel_path);
    }
    if (header[0] != 0x7f || header[1] != 'E' || header[2] != 'L' ||
        header[3] != 'F') {
        return fail("not an ELF file: " + rel_path);
    }
    if (header[4] != 2 || header[5] != 1 || header[6] != 1) {
        return fail("not a 64-bit little-endian ELF: " + rel_path);
    }
    auto u16 = [](const unsigned char* p) {
        return static_cast<uint16_t>(
            static_cast<uint16_t>(p[0]) |
            (static_cast<uint16_t>(p[1]) << 8));
    };
    auto u32 = [](const unsigned char* p) {
        return static_cast<uint32_t>(
            static_cast<uint32_t>(p[0]) |
            (static_cast<uint32_t>(p[1]) << 8) |
            (static_cast<uint32_t>(p[2]) << 16) |
            (static_cast<uint32_t>(p[3]) << 24));
    };
    auto u64 = [](const unsigned char* p) {
        uint64_t value = 0;
        for (int i = 7; i >= 0; --i) {
            value = (value << 8) | static_cast<uint64_t>(p[i]);
        }
        return value;
    };
    const uint16_t type = u16(header + 16);
    const uint16_t machine = u16(header + 18);
    const uint32_t version = u32(header + 20);
    const uint64_t phoff = u64(header + 32);
    const uint16_t phentsize = u16(header + 54);
    const uint16_t phnum = u16(header + 56);
    if (type != 2 && type != 3) {
        return fail("unexpected ELF object type: " + rel_path);
    }
    if (machine != 0xb7) {
        return fail("not an AArch64 ELF: " + rel_path);
    }
    if (version != 1) {
        return fail("unexpected ELF version: " + rel_path);
    }
    if (phnum == 0) {
        return fail("missing ELF program headers: " + rel_path);
    }
    if (phentsize < 56) {
        return fail("invalid ELF program header size: " + rel_path);
    }
    const uint64_t tableBytes =
        static_cast<uint64_t>(phentsize) * static_cast<uint64_t>(phnum);
    const uint64_t fileSize = static_cast<uint64_t>(st.st_size);
    if (phoff > fileSize || tableBytes > fileSize - phoff) {
        return fail("ELF program headers out of bounds: " + rel_path);
    }
    return true;
}

inline RomProfileResult detectRomProfile(const std::string& vendor_root,
                                         const std::string& etc_root = "/system/etc") {
    using namespace j706f_rom_profile_detail;
    RomProfileResult result;
    std::string buildProp;
    if (!readTextFile(vendor_root + "/build.prop", buildProp)) {
        result.reason = "missing_build_prop";
        return result;
    }
    const PropMap props = parseProperties(buildProp);
    result.vendor_device = propValue(props, "ro.product.vendor.device");
    result.vendor_incremental =
        propValue(props, "ro.vendor.build.version.incremental");
    result.vendor_release = propValue(props, "ro.vendor.build.version.release");
    result.vendor_patchlevel =
        propValue(props, "ro.vendor.build.security_patch");
    if (result.vendor_patchlevel.empty()) {
        result.vendor_patchlevel =
            propValue(props, "ro.vendor.build.version.security_patch");
    }
    if (result.vendor_patchlevel.empty()) {
        result.vendor_patchlevel =
            propValue(props, "ro.build.version.security_patch");
    }
    result.vendor_type = propValue(props, "ro.vendor.build.type");
    const std::string sdkText = propValue(props, "ro.vendor.build.version.sdk");
    if (!parseDecimalInt(sdkText, result.vendor_sdk)) result.vendor_sdk = 0;
    std::string fingerprint = propValue(props, "ro.vendor.build.fingerprint");
    if (fingerprint.empty()) {
        fingerprint = propValue(props, "ro.build.fingerprint");
    }

    if (result.vendor_device != "J706F") {
        result.reason = "unexpected_vendor_device";
        return result;
    }
    if (result.vendor_sdk < 30) {
        result.reason = "unsupported_vendor_sdk";
        return result;
    }

    if (result.vendor_sdk == 30 &&
        result.vendor_incremental ==
            "TB-J706F_USR_S630601_2308281216_Q00067_ROW") {
        result.profile_id = "row_a11_s630601";
        result.pin_mode = "strict_sha256";
        result.pin_file = etc_root + "/j706f-row.sha256";
    } else if ((result.vendor_sdk >= 31 && result.vendor_sdk <= 32 &&
                (startsWith(result.vendor_incremental, "TB-J706F") ||
                 result.vendor_release == "12" ||
                 containsCI(result.vendor_incremental, "zui") ||
                 containsCI(fingerprint, "zui"))) ||
               (result.vendor_sdk == 30 &&
                (!propValue(props, "ro.vendor.config.zui.devicetype").empty() ||
                 startsWith(result.vendor_incremental, "14.") ||
                 containsCI(fingerprint, "J706F_PRC") ||
                 containsCI(fingerprint, ":12/")))) {
        result.profile_id = "zui14_a12";
    } else {
        result.profile_id = "custom_rom";
        result.pin_mode = "dynamic_elf_verified";
        result.pin_file.clear();
    }

    // Select the active UFS fstab strictly in order. Never inspect fstab.emmc.
    const char* const fstabCandidates[] = {
        "fstab.default", "fstab.qcom", "fstab.sm6150"};
    std::string fstabText;
    for (const char* name : fstabCandidates) {
        if (readTextFile(vendor_root + "/etc/" + name, fstabText)) {
            result.fstab_source = name;
            break;
        }
    }
    bool foundData = false;
    if (!result.fstab_source.empty()) {
        parseFstabData(fstabText, result, foundData);
    }
    if (!foundData || result.data_fs == "unknown") {
        result.data_fs = "unknown";
        result.data_mount_opts.clear();
    }

    // Parse VINTF manifests: manifest.xml plus manifest/*.xml.
    SecurityHals hals;
    std::string manifest;
    if (readTextFile(vendor_root + "/etc/vintf/manifest.xml", manifest)) {
        processVintfContent(manifest, hals);
    }
    const std::string manifestDir = vendor_root + "/etc/vintf/manifest";
    DIR* dir = opendir(manifestDir.c_str());
    if (dir) {
        std::vector<std::string> names;
        errno = 0;
        while (struct dirent* item = readdir(dir)) {
            const std::string name(item->d_name);
            if (name == "." || name == "..") continue;
            if (name.size() < 4 ||
                name.compare(name.size() - 4, 4, ".xml") != 0) {
                continue;
            }
            names.push_back(name);
        }
        closedir(dir);
        std::sort(names.begin(), names.end());
        for (const std::string& name : names) {
            std::string xml;
            if (readTextFile(manifestDir + "/" + name, xml)) {
                processVintfContent(xml, hals);
            }
        }
    }
    if (hals.keymintAidl) {
        result.hal_keymaster = "aidl_keymint";
    } else if (hals.keymaster.matches("4.1")) {
        result.hal_keymaster = "hidl_4_1";
    } else if (hals.keymaster.matches("4.0")) {
        result.hal_keymaster = "hidl_4_0";
    } else {
        result.hal_keymaster = "unknown";
    }
    if (hals.gatekeeperAidl) {
        result.hal_gatekeeper = "aidl_gatekeeper";
    } else if (hals.gatekeeper.matches("1.0")) {
        result.hal_gatekeeper = "hidl_1_0";
    } else {
        result.hal_gatekeeper = "unknown";
    }

    // Static ZUI 14 pinning is only for the verified 14.0.280_230626 /
    // Keymaster 4.0 pair with the pin file present. Keymaster 4.1 and every
    // other ZUI 14 build use dynamic ELF verification instead.
    if (result.profile_id == "zui14_a12") {
        const std::string zuiPin = etc_root + "/j706f-zui14.sha256";
        struct stat pinStat {};
        if (result.vendor_incremental == "14.0.280_230626" &&
            result.hal_keymaster == "hidl_4_0" &&
            stat(zuiPin.c_str(), &pinStat) == 0 && S_ISREG(pinStat.st_mode)) {
            result.pin_mode = "strict_sha256";
            result.pin_file = zuiPin;
        } else {
            result.pin_mode = "dynamic_elf_verified";
            result.pin_file.clear();
        }
    }

    // Verify required ARM64 ELF binaries for the detected HAL stack.
    const bool hidlKeymaster = result.hal_keymaster == "hidl_4_0" ||
                               result.hal_keymaster == "hidl_4_1";
    const bool hidlGatekeeper = result.hal_gatekeeper == "hidl_1_0";
    if (hidlKeymaster && hidlGatekeeper) {
        const char* keymaster = result.hal_keymaster == "hidl_4_1"
            ? "bin/hw/android.hardware.keymaster@4.1-service-qti"
            : "bin/hw/android.hardware.keymaster@4.0-service-qti";
        result.elf_verified =
            verifyArm64ElfUnderRoot(vendor_root, "bin/qseecomd") &&
            verifyArm64ElfUnderRoot(vendor_root, "bin/hw/vendor.qti.hardware.qseecom@1.0-service") &&
            verifyArm64ElfUnderRoot(vendor_root, keymaster) &&
            verifyArm64ElfUnderRoot(vendor_root, "bin/hw/android.hardware.gatekeeper@1.0-service-qti");
    }

    // Fail-closed reason precedence for unsupported or unverified profiles.
    if (result.hal_keymaster == "aidl_keymint") {
        result.reason = "keymint_aidl_not_yet_supported";
    } else if (result.metadata_encryption != "none") {
        result.reason = "metadata_encryption_not_yet_supported";
    } else if ((result.data_fs != "f2fs" && result.data_fs != "ext4") ||
               result.data_mount_opts.empty()) {
        result.reason = "unsupported_data_fs";
    } else if (!hidlKeymaster) {
        result.reason = "keymaster_hal_unknown";
    } else if (!hidlGatekeeper) {
        result.reason = "gatekeeper_hal_unknown";
    } else if (!result.elf_verified) {
        result.reason = "hal_elf_verification_failed";
    }
    result.unlock_supported =
        result.profile_id != "unknown" && result.elf_verified &&
        (result.data_fs == "f2fs" || result.data_fs == "ext4") &&
        !result.data_mount_opts.empty() && result.metadata_encryption == "none" &&
        hidlKeymaster && hidlGatekeeper;
    if (!result.unlock_supported && result.reason.empty()) {
        result.reason = "profile_rejected";
    }
    return result;
}

namespace j706f {
using ::RomProfileResult;
using ::detectRomProfile;
using ::verifyArm64ElfUnderRoot;
}  // namespace j706f

#endif  // J706F_ROM_PROFILE_H
