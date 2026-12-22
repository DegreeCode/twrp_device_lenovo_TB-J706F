// QEMU only. Replace USB registration in a separate minadbd build.
// Exercise the actual sideload-host service, FUSE provider and recovery socket.
#include <android-base/file.h>
#include <algorithm>
#include <array>
#include <unistd.h>

static int serve_fixture() {
    std::string zip;
    if (!android::base::ReadFileToString("/tmp/lab.zip", &zip) || zip.empty()) return 1;
    constexpr size_t block = 65536;
    auto fd = daemon_service_to_fd("sideload-host:" + std::to_string(zip.size()) +
                                   ":" + std::to_string(block), nullptr);
    if (fd.get() < 0) return 2;
    std::string trace;
    for (unsigned n = 0; n < 128; ++n) {
        std::array<char, 8> request;
        if (!android::base::ReadFully(fd.get(), request.data(), request.size())) return 3;
        std::string msg(request.data(), request.size());
        trace += msg + "\n";
        if (msg == "DONEDONE") {
            return android::base::WriteStringToFile(trace, "/tmp/lab.trace") ? 0 : 4;
        }
        if (msg.find_first_not_of("0123456789") != std::string::npos) return 5;
        size_t offset = strtoul(msg.c_str(), nullptr, 10) * block;
        if (offset >= zip.size()) return 6;
        if (!android::base::WriteFully(fd.get(), zip.data() + offset,
                                       std::min(block, zip.size() - offset))) return 7;
    }
    return 8;
}
