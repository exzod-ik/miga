#pragma once
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <string>
#include <sys/ioctl.h>
#include <unistd.h>
#include <vector>

namespace miga::server {
class TunDevice {
    int fd_ = -1;
public:
    std::atomic<uint64_t> writeErrors{0}, readErrors{0};
    std::atomic<int> lastWriteError{0}, lastReadError{0};

    TunDevice() = default;
    TunDevice(const TunDevice&) = delete;
    TunDevice& operator=(const TunDevice&) = delete;
    ~TunDevice() { Close(); }

    void Close() {
        if (fd_ >= 0) close(fd_);
        fd_ = -1;
    }
    void Adopt(int fd) {
        Close();
        fd_ = fd;
    }
    int Descriptor() const { return fd_; }

    bool Open(const std::string& address, bool (*run)(const std::vector<std::string>&)) {
        if (fd_ >= 0) return false;
        fd_ = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (fd_ < 0) return false;
        ifreq request{};
        request.ifr_flags = IFF_TUN | IFF_NO_PI;
        std::strcpy(request.ifr_name, "tun_miga");
        if (ioctl(fd_, TUNSETIFF, &request) == 0 &&
            run({"ip", "addr", "replace", address, "dev", "tun_miga"}) &&
            run({"ip", "link", "set", "dev", "tun_miga", "mtu", "65535", "up"})) return true;
        Close();
        return false;
    }

    ssize_t Read(uint8_t* packet, size_t capacity) {
        const auto length = read(fd_, packet, capacity);
        if (length < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            lastReadError.store(errno, std::memory_order_relaxed);
            readErrors.fetch_add(1, std::memory_order_relaxed);
        }
        return length;
    }

    bool Write(const uint8_t* packet, size_t length) {
        const auto written = write(fd_, packet, length);
        if (written == static_cast<ssize_t>(length)) return true;
        lastWriteError.store(written < 0 ? errno : EIO, std::memory_order_relaxed);
        writeErrors.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
};
}
