#pragma once

#include "../ProcessIdentityCache.h"
#include <unordered_set>

namespace miga::runtime {
class ProcessHistory {
public:
    static std::shared_ptr<ProcessHistory> Start();
    ~ProcessHistory();
    std::string Match(const ProcessIdentity& process, const std::unordered_set<std::string>& rules, bool& pending);
    void Flush(const ProcessIdentity& process);
private:
    ProcessHistory();
    struct State;
    std::unique_ptr<State> state;
};
}
