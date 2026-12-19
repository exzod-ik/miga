#pragma once

#include <cerrno>
#include <chrono>

namespace miga::server {
template<class Ready, class Send, class Complete, class Now = decltype(&std::chrono::steady_clock::now)>
void SendDatagramBatch(unsigned count, Ready ready, Send send, Complete complete,
                       Now now = std::chrono::steady_clock::now)
{
    unsigned first = 0;
    while (first < count && ready())
    {
        const unsigned remaining = count - first;
        const auto submitted = now();
        const int sent = send(first, remaining);
        if (sent < 0 && errno == EINTR) continue;
        const int error = sent > 0 ? 0 : (sent < 0 ? errno : EIO);
        const unsigned consumed = sent > 0 ? unsigned(sent) :
            (error == EAGAIN || error == EWOULDBLOCK ? remaining : 1);
        complete(first, consumed, error, submitted);
        first += consumed;
    }
    if (first < count) complete(first, count - first, ECANCELED, std::chrono::steady_clock::time_point{});
}
}
