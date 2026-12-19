#include "ProcessIdentityCache.h"

ProcessIdentity::ProcessIdentity(uint32_t id, std::function<bool()> alive, std::function<std::string()> readName, uint64_t start,
    std::function<bool()> installedAgent)
    : pid(id), created(start), isAlive(std::move(alive)), readName_(std::move(readName)),
      installedAgent_(std::move(installedAgent)) {}

bool ProcessIdentity::IsInstalledAgent() const {
    if (!installedAgent_ || _stricmp(Name().c_str(), "MIGA.exe") != 0) return false;
    std::call_once(identityCheck_, [this] { isAgent_ = installedAgent_(); });
    return isAgent_;
}

std::string ProcessIdentity::Name() const {
    std::lock_guard lock(mutex_);
    const auto now = std::chrono::steady_clock::now();
    if (name_ == "unknown" && now >= retryAt_) {
        name_ = readName_();
        retryAt_ = now + std::chrono::seconds(1);
    }
    return name_;
}

void ProcessIdentityCache::Cleanup() {
    std::lock_guard lock(mutex_);
    for (auto it = entries_.begin(); it != entries_.end();) {
        if (!it->second.process->isAlive()) {
            order_.erase(it->second.position);
            it = entries_.erase(it);
        }
        else ++it;
    }
}

void ProcessIdentityCache::Clear() {
    std::lock_guard lock(mutex_);
    entries_.clear();
    order_.clear();
}
