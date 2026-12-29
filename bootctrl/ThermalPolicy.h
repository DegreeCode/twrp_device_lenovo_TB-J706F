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

inline int roundMilliCToC(int milliC) {
    return (milliC >= 0 ? (milliC + 500) : (milliC - 500)) / 1000;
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

inline bool isCpuSubsystemThermalZoneType(const std::string& type) {
    const std::string cleaned = thermal_detail::trim(type);
    constexpr char kPrefix[] = "cpuss-";
    constexpr char kSuffix[] = "-usr";
    constexpr size_t kPrefixLen = sizeof(kPrefix) - 1;
    constexpr size_t kSuffixLen = sizeof(kSuffix) - 1;
    return cleaned.size() > kPrefixLen + kSuffixLen &&
           cleaned.compare(0, kPrefixLen, kPrefix) == 0 &&
           cleaned.compare(cleaned.size() - kSuffixLen, kSuffixLen, kSuffix) == 0;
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
    if (isCpuSubsystemThermalZoneType(cleaned)) return true;
    auto matches = [&](const char* prefix, const char* suffix) {
        const size_t prefixLen = std::strlen(prefix);
        const size_t suffixLen = std::strlen(suffix);
        return cleaned.size() > prefixLen + suffixLen &&
               cleaned.compare(0, prefixLen, prefix) == 0 &&
               cleaned.compare(cleaned.size() - suffixLen, suffixLen, suffix) == 0;
    };
    return matches("cpu-1-", "-usr") || matches("cpu-0-", "-usr") ||
           matches("cpu-", "-usr");
}

inline bool parseThermalMilliC(const std::string& raw, int& milliCOut) {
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
    long long milliC = 0;
    if (magnitude >= 1000ULL) {
        milliC = v;
    } else if (magnitude >= 150ULL) {
        milliC = v * 100LL;
    } else {
        milliC = v * 1000LL;
    }
    if (milliC < -40000LL || milliC > 150000LL) return false;
    milliCOut = static_cast<int>(milliC);
    return true;
}

inline bool parseThermalTempC(const std::string& raw, int& tempCOut) {
    int milliC = 0;
    if (!parseThermalMilliC(raw, milliC)) return false;
    tempCOut = thermal_detail::roundMilliCToC(milliC);
    return true;
}

inline std::vector<std::string> discoverCpuThermalPaths(
    const std::string& thermalRoot = "/sys/class/thermal",
    std::vector<std::string>* coreFallback = nullptr) {
    if (coreFallback) coreFallback->clear();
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
    // Prefer steady CPU subsystem sensors (cpuss-*-usr) over individual core
    // hotspot sensors (cpu-*-usr) to avoid transient +15C UI redraw spikes.
    std::vector<std::string> subsystemPaths;
    std::vector<std::string> corePaths;
    for (const auto& zone : zones) {
        std::string type;
        if (!thermal_detail::readSmallFile(base + zone.second + "/type", type)) {
            continue;
        }
        if (isCpuSubsystemThermalZoneType(type)) {
            subsystemPaths.push_back(base + zone.second + "/temp");
        } else if (isCpuThermalZoneType(type)) {
            corePaths.push_back(base + zone.second + "/temp");
        }
    }
    if (subsystemPaths.empty()) return corePaths;
    if (coreFallback) *coreFallback = std::move(corePaths);
    return subsystemPaths;
}

class CpuThermalMonitor {
  public:
    std::string thermalRoot = "/sys/class/thermal";
    std::string fallbackPath;
    std::vector<std::string> paths_;
    int cachedTempC_ = 0;
    int smoothedMilliC_ = 0;
    double lastReadMonoSec_ = 0.0;
    bool hasValidReading_ = false;
    bool hasSmoothed_ = false;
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
    CpuThermalMonitor(CpuThermalMonitor&&) = delete;
    CpuThermalMonitor& operator=(CpuThermalMonitor&&) = delete;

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
        int sampleMilliC = 0;
        if (readZonesMilliC(sampleMilliC)) {
            updateCache(sampleMilliC);
            outC = cachedTempC_;
            return true;
        }
        scan();
        if (readZonesMilliC(sampleMilliC)) {
            updateCache(sampleMilliC);
            outC = cachedTempC_;
            return true;
        }
        hasValidReading_ = false;
        hasSmoothed_ = false;
        int fallbackMilliC = 0;
        if (readFallbackMilliC(fallbackMilliC)) {
            updateCache(fallbackMilliC);
            outC = cachedTempC_;
            return true;
        }
        return false;
    }

  private:
    static constexpr int kEmaAlphaPct = 35;      // 35% new + 65% previous
    static constexpr int kMaxStepMilliC = 3000;  // max +-3.0C per refresh

    mutable std::mutex mu_;
    std::vector<std::string> coreFallback_;

    static double monotonicSec() {
        struct timespec ts {};
        if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0.0;
        return static_cast<double>(ts.tv_sec) +
               static_cast<double>(ts.tv_nsec) / 1000000000.0;
    }

    void ensureScanned() {
        if (!scanned_) scan();
    }

    void scan() {
        paths_ = discoverCpuThermalPaths(thermalRoot, &coreFallback_);
        scanned_ = true;
    }

    void updateCache(int sampleMilliC) {
        if (!hasSmoothed_) {
            smoothedMilliC_ = sampleMilliC;
            hasSmoothed_ = true;
        } else {
            const long long blended =
                (static_cast<long long>(kEmaAlphaPct) * sampleMilliC +
                 static_cast<long long>(100 - kEmaAlphaPct) * smoothedMilliC_);
            int next = static_cast<int>(
                (blended >= 0 ? (blended + 50) : (blended - 50)) / 100);
            const int delta = next - smoothedMilliC_;
            if (delta > kMaxStepMilliC) {
                next = smoothedMilliC_ + kMaxStepMilliC;
            } else if (delta < -kMaxStepMilliC) {
                next = smoothedMilliC_ - kMaxStepMilliC;
            }
            smoothedMilliC_ = next;
        }
        cachedTempC_ = thermal_detail::roundMilliCToC(smoothedMilliC_);
        lastReadMonoSec_ = monotonicSec();
        hasValidReading_ = true;
    }

    bool readZonesMilliC(int& outMilliC) const {
        return readMedianMilliC(paths_, outMilliC) ||
               readMedianMilliC(coreFallback_, outMilliC);
    }

    static bool readMedianMilliC(const std::vector<std::string>& paths, int& outMilliC) {
        std::vector<int> samples;
        samples.reserve(paths.size());
        for (const std::string& path : paths) {
            std::string raw;
            if (!thermal_detail::readSmallFile(path, raw)) continue;
            int milliC = 0;
            if (!parseThermalMilliC(raw, milliC)) continue;
            samples.push_back(milliC);
        }
        if (samples.empty()) return false;
        std::sort(samples.begin(), samples.end());
        const size_t n = samples.size();
        if ((n & 1U) == 1U) {
            outMilliC = samples[n / 2];
        } else {
            const long long sum = static_cast<long long>(samples[n / 2 - 1]) +
                                  static_cast<long long>(samples[n / 2]);
            outMilliC = static_cast<int>(
                (sum >= 0 ? (sum + 1) : (sum - 1)) / 2);
        }
        return true;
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

    bool readFallbackMilliC(int& outMilliC) const {
        if (!fallbackAllowed()) return false;
        std::string raw;
        if (!thermal_detail::readSmallFile(fallbackPath, raw)) return false;
        int milliC = 0;
        if (!parseThermalMilliC(raw, milliC)) return false;
        outMilliC = milliC;
        return true;
    }
};

}  // namespace j706f

#endif  // J706F_THERMAL_POLICY_H
