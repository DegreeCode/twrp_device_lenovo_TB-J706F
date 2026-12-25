#ifndef J706F_THERMAL_POLICY_H
#define J706F_THERMAL_POLICY_H

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fcntl.h>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace j706f {

namespace thermal_detail {

inline std::string trim(const std::string& value) {
    size_t begin = 0;
    while (begin < value.size() &&
           (value[begin] == ' ' || value[begin] == '\t' ||
            value[begin] == '\r' || value[begin] == '\n')) {
        ++begin;
    }
    size_t end = value.size();
    while (end > begin &&
           (value[end - 1] == ' ' || value[end - 1] == '\t' ||
            value[end - 1] == '\r' || value[end - 1] == '\n')) {
        --end;
    }
    return value.substr(begin, end - begin);
}

inline bool endsWith(const std::string& value, const std::string& suffix) {
    return value.size() >= suffix.size() &&
           value.compare(value.size() - suffix.size(), suffix.size(), suffix) == 0;
}

inline bool readSmallFile(const std::string& path, std::string& out,
                          size_t maxBytes = 256) {
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    out.clear();
    char buf[256];
    for (;;) {
        const ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            out.clear();
            return false;
        }
        if (n == 0) break;
        if (out.size() + static_cast<size_t>(n) > maxBytes) {
            close(fd);
            out.clear();
            return false;
        }
        out.append(buf, static_cast<size_t>(n));
    }
    if (close(fd) != 0) {
        out.clear();
        return false;
    }
    return true;
}

}  // namespace thermal_detail

inline bool isDummyThermalZoneType(const std::string& type) {
    const std::string cleaned = thermal_detail::trim(type);
    return cleaned == "pm6150-tz" || cleaned == "pm6150l-tz";
}

inline bool isCpuThermalZoneType(const std::string& type) {
    const std::string cleaned = thermal_detail::trim(type);
    if (cleaned.empty()) return false;
    if (isDummyThermalZoneType(cleaned)) return false;
    if (cleaned.rfind("bcl", 0) == 0 || cleaned.rfind("ibat", 0) == 0 ||
        cleaned.rfind("vbat", 0) == 0 || cleaned.rfind("skin", 0) == 0 ||
        cleaned.rfind("xo", 0) == 0) {
        return false;
    }
    if (thermal_detail::endsWith(cleaned, "-step") ||
        thermal_detail::endsWith(cleaned, "-lowf")) {
        return false;
    }
    auto matches = [&](const char* prefix, const char* suffix) {
        const size_t prefixLen = std::strlen(prefix);
        const size_t suffixLen = std::strlen(suffix);
        return cleaned.size() > prefixLen + suffixLen &&
               cleaned.compare(0, prefixLen, prefix) == 0 &&
               cleaned.compare(cleaned.size() - suffixLen, suffixLen, suffix) == 0;
    };
    return matches("cpu-1-", "-usr") || matches("cpu-0-", "-usr") ||
           matches("cpuss-", "-usr") || matches("cpu-", "-usr");
}

inline bool parseThermalTempC(const std::string& raw, int& tempCOut) {
    const std::string text = thermal_detail::trim(raw);
    if (text.empty()) return false;
    errno = 0;
    char* end = nullptr;
    const long value = std::strtol(text.c_str(), &end, 10);
    if (end == text.c_str() || *end != '\0' || errno == ERANGE) return false;
    if (value == LONG_MIN || value > 1000000000L || value < -1000000000L) {
        return false;
    }
    const long long v = static_cast<long long>(value);
    const unsigned long long magnitude =
        v >= 0 ? static_cast<unsigned long long>(v)
               : static_cast<unsigned long long>(-v);
    long long celsius = 0;
    if (magnitude >= 1000ULL) {
        celsius = (v >= 0 ? (v + 500) : (v - 500)) / 1000;
    } else if (magnitude >= 150ULL) {
        celsius = (v >= 0 ? (v + 5) : (v - 5)) / 10;
    } else {
        celsius = v;
    }
    if (celsius < -40 || celsius > 150) return false;
    tempCOut = static_cast<int>(celsius);
    return true;
}

inline std::vector<std::string> discoverCpuThermalPaths(
    const std::string& thermalRoot = "/sys/class/thermal") {
    std::vector<std::pair<unsigned long long, std::string>> zones;
    if (thermalRoot.empty()) return {};
    DIR* dir = opendir(thermalRoot.c_str());
    if (!dir) return {};
    const std::string prefix = "thermal_zone";
    errno = 0;
    while (struct dirent* entry = readdir(dir)) {
        const std::string name(entry->d_name);
        if (name.rfind(prefix, 0) != 0 || name.size() == prefix.size()) continue;
        const std::string suffix = name.substr(prefix.size());
        bool numeric = true;
        for (char c : suffix) {
            if (c < '0' || c > '9') {
                numeric = false;
                break;
            }
        }
        if (!numeric) continue;
        errno = 0;
        char* end = nullptr;
        const unsigned long long index = std::strtoull(suffix.c_str(), &end, 10);
        if (errno == ERANGE || !end || *end != '\0') continue;
        zones.emplace_back(index, name);
    }
    closedir(dir);
    std::sort(zones.begin(), zones.end(),
              [](const auto& a, const auto& b) {
                  if (a.first != b.first) return a.first < b.first;
                  return a.second < b.second;
              });
    const std::string base =
        thermalRoot.back() == '/' ? thermalRoot : thermalRoot + "/";
    std::vector<std::string> paths;
    for (const auto& zone : zones) {
        std::string type;
        if (!thermal_detail::readSmallFile(base + zone.second + "/type", type)) {
            continue;
        }
        if (!isCpuThermalZoneType(type)) continue;
        paths.push_back(base + zone.second + "/temp");
    }
    return paths;
}

class CpuThermalMonitor {
  public:
    std::string thermalRoot = "/sys/class/thermal";
    std::string fallbackPath;
    std::vector<std::string> paths_;
    int cachedTempC_ = 0;
    double lastReadMonoSec_ = 0.0;
    bool hasValidReading_ = false;
    bool scanned_ = false;
    double ttlSec = 2.0;

    CpuThermalMonitor() = default;
    explicit CpuThermalMonitor(std::string thermalRoot_,
                               std::string fallbackPath_ = std::string(),
                               double ttlSec_ = 2.0)
        : thermalRoot(std::move(thermalRoot_)),
          fallbackPath(std::move(fallbackPath_)),
          ttlSec(ttlSec_) {}
    CpuThermalMonitor(const CpuThermalMonitor&) = delete;
    CpuThermalMonitor& operator=(const CpuThermalMonitor&) = delete;

    bool hasSensor() {
        std::lock_guard<std::mutex> lock(mu_);
        ensureScanned();
        if (!paths_.empty()) return true;
        return fallbackAllowed();
    }

    bool readTempC(int& outC, bool forceRefresh = false) {
        std::lock_guard<std::mutex> lock(mu_);
        const double now = monotonicSec();
        if (!forceRefresh && hasValidReading_ &&
            (now - lastReadMonoSec_) < ttlSec) {
            outC = cachedTempC_;
            return true;
        }
        ensureScanned();
        int best = 0;
        bool found = false;
        if (readZones(best, found)) {
            updateCache(best);
            outC = best;
            return true;
        }
        paths_ = discoverCpuThermalPaths(thermalRoot);
        scanned_ = true;
        best = 0;
        found = false;
        if (readZones(best, found)) {
            updateCache(best);
            outC = best;
            return true;
        }
        hasValidReading_ = false;
        if (!paths_.empty()) return false;
        int fallbackTemp = 0;
        if (readFallback(fallbackTemp)) {
            updateCache(fallbackTemp);
            outC = fallbackTemp;
            return true;
        }
        return false;
    }

  private:
    static double monotonicSec() {
        struct timespec ts {};
        if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0.0;
        return static_cast<double>(ts.tv_sec) +
               static_cast<double>(ts.tv_nsec) / 1000000000.0;
    }

    void ensureScanned() {
        if (scanned_) return;
        paths_ = discoverCpuThermalPaths(thermalRoot);
        scanned_ = true;
    }

    void updateCache(int tempC) {
        cachedTempC_ = tempC;
        lastReadMonoSec_ = monotonicSec();
        hasValidReading_ = true;
    }

    bool readZones(int& outBest, bool& found) const {
        found = false;
        int best = 0;
        for (const std::string& path : paths_) {
            std::string raw;
            if (!thermal_detail::readSmallFile(path, raw)) continue;
            int tempC = 0;
            if (!parseThermalTempC(raw, tempC)) continue;
            if (!found || tempC > best) {
                best = tempC;
                found = true;
            }
        }
        if (found) outBest = best;
        return found;
    }

    bool fallbackIsDummy() const {
        if (fallbackPath.empty()) return false;
        const size_t slash = fallbackPath.find_last_of('/');
        if (slash == std::string::npos) return false;
        const std::string dir = fallbackPath.substr(0, slash);
        const size_t dirSlash = dir.find_last_of('/');
        const std::string base =
            dirSlash == std::string::npos ? dir : dir.substr(dirSlash + 1);
        if (base.rfind("thermal_zone", 0) != 0) return false;
        std::string type;
        if (!thermal_detail::readSmallFile(dir + "/type", type)) return true;
        return isDummyThermalZoneType(type);
    }

    bool fallbackAllowed() const {
        if (fallbackPath.empty()) return false;
        struct stat st {};
        if (stat(fallbackPath.c_str(), &st) != 0) return false;
        return !fallbackIsDummy();
    }

    bool readFallback(int& outC) const {
        if (!fallbackAllowed()) return false;
        std::string raw;
        if (!thermal_detail::readSmallFile(fallbackPath, raw)) return false;
        int tempC = 0;
        if (!parseThermalTempC(raw, tempC)) return false;
        outC = tempC;
        return true;
    }

    mutable std::mutex mu_;
};

}  // namespace j706f

#endif  // J706F_THERMAL_POLICY_H
