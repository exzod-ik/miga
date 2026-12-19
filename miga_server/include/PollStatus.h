#pragma once

#include <cerrno>
#include <poll.h>
#include <sys/socket.h>

namespace miga::server {
struct PollStatus {
    int ready;
    int error;

    template<class Wait>
    static PollStatus WaitForInput(Wait wait) {
        const int count = wait();
        if (count >= 0) return {count, 0};
        return {0, errno == EINTR ? 0 : errno};
    }

    template<class Report>
    void Inspect(const pollfd& descriptor, bool udp, Report report) {
        const short events = descriptor.revents;
        if (!(events & (POLLERR | POLLHUP | POLLNVAL))) return;
        if (events & POLLNVAL) error = EBADF;
        else if (events & POLLHUP) error = EPIPE;
        else if (!udp) error = EIO;
        else {
            int pending = 0;
            socklen_t length = sizeof(pending);
            if (getsockopt(descriptor.fd, SOL_SOCKET, SO_ERROR, &pending, &length) != 0)
                error = errno;
            else if (pending) report(pending);
            else error = EIO;
        }
    }
};
}
