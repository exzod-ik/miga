#pragma once

#include "ControlPortSignature.h"
#include "nlohmann/json.hpp"
#include <sodium.h>

namespace miga::v2 {
inline bool ApplyControlPortUpdate(const nlohmann::json& update, Invitation& invitation, bool allowCurrent = false)
{
    try {
        if (!update.is_object() || update.size() != 6 || !update.at("version").is_number_integer() ||
            update.at("version").get<int>() != 2)
            return false;
        const auto& host = update.at("host").get_ref<const std::string&>();
        const auto& key = update.at("server_key").get_ref<const std::string&>();
        if (host != invitation.host || key != Base64(invitation.serverKey.data(), invitation.serverKey.size()))
            return false;
        const auto readRange = [](const nlohmann::json& value, uint16_t& start, uint16_t& end) {
            if (!value.is_array() || value.size() != 2 || !value[0].is_number_integer() || !value[1].is_number_integer())
                return false;
            const auto first = value[0].get<int64_t>(), last = value[1].get<int64_t>();
            if (first < 1024 || last > 65535 || first > last) return false;
            start = static_cast<uint16_t>(first);
            end = static_cast<uint16_t>(last);
            return true;
        };
        uint16_t oldStart, oldEnd, nextStart, nextEnd;
        if (!readRange(update.at("old_ports"), oldStart, oldEnd) || !readRange(update.at("new_ports"), nextStart, nextEnd) ||
            (oldStart == nextStart && oldEnd == nextEnd))
            return false;
        const bool previous = oldStart == invitation.portStart && oldEnd == invitation.portEnd;
        const bool current = allowCurrent && nextStart == invitation.portStart && nextEnd == invitation.portEnd;
        if (!previous && !current)
            return false;
        const auto message = std::string(ControlPortDomain) + host + "\n" + key + "\n" +
            std::to_string(oldStart) + ":" + std::to_string(oldEnd) + "\n" + std::to_string(nextStart) + ":" + std::to_string(nextEnd);
        Bytes received;
        ControlPortSignature proof{};
        if (!Unbase64(update.at("proof").get_ref<const std::string&>(), received) || received.size() != proof.size())
            return false;
        std::copy(received.begin(), received.end(), proof.begin());
        if (!VerifyControlPorts(invitation.serverKey, message, proof))
            return false;
        invitation.portStart = nextStart;
        invitation.portEnd = nextEnd;
        return true;
    } catch (const nlohmann::json::exception&) {
        return false;
    }
}
}
