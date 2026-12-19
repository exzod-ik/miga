#include "V2ServerInternal.h"

namespace miga::v2
{
Json V2Server::Impl::SessionsCommand(const Json &command, const std::string &operation, const ClientId *initiator,
                                     size_t maximumPayload)
{
    if (!adminBound)
        return Json{{"error", "server_not_running"}};
    if (operation == "list")
    {
        Id after{};
        if (command.contains("after") && !ReadEncodedId(command.at("after").get<std::string>(), after))
            return Json{{"error", "invalid_cursor"}};
        Json rows = Json::array();
        std::string last;
        for (auto it = command.contains("after") ? sessions.upper_bound(after) : sessions.begin(); it != sessions.end(); ++it)
        {
            const auto &session = *it->second;
            const auto id = Base64(session.id.data(), session.id.size());
            rows.push_back({{"id", id}, {"client_id", Base64(session.client.data(), session.client.size())},
                            {"state", session.active ? "active" : "pending"},
                            {"protocol", session.transport3 ? "3.0" : session.version == ControlVersion::V21 ? "2.1" : "2.0"}});
            if (Json{{"sessions", rows}, {"next", id}}.dump().size() > maximumPayload || rows.size() > ClientPageSize)
            {
                if (last.empty()) return Json{{"error", "response_too_large"}};
                rows.erase(rows.size() - 1);
                return Json{{"sessions", std::move(rows)}, {"next", last}};
            }
            last = id;
        }
        return Json{{"sessions", std::move(rows)}, {"next", nullptr}};
    }
    if (operation != "disconnect")
        return Json{{"error", "unknown_operation"}};
    Id id{};
    if (!ReadEncodedId(command.at("id").get<std::string>(), id))
        return Json{{"error", "invalid_id"}};
    const auto target = sessions.find(id);
    if (target == sessions.end())
        return Json{{"error", "session_not_found"}};
    if (initiator && target->second->client == *initiator)
        return Json{{"error", "permission_denied"}};
    if (target->second->transport3) Disconnect3(id);
    else
    {
        Close(*target->second);
        sessions.erase(target);
    }
    Publish();
    return Json{{"ok", true}};
}

Json V2Server::Impl::DispatchAdminCommand(const Json &command, const ClientId *initiator,
                                         const AdminCacheLookup &lookup, size_t maximumPayload, const std::shared_ptr<Socket> &socket)
{
    auto &database = AdminDatabase();
    const auto scope = command.at("scope").get<std::string>();
    const auto operation = command.at("operation").get<std::string>();
    const bool editsRole = operation == "add" || operation == "add_once" || operation == "update";
    if (initiator)
    {
        const auto authorized = database.ReadActiveAdmin(*initiator);
        if (!authorized) return Json{{"error", "database_unavailable"}};
        if (!*authorized) return Json{{"error", "permission_denied"}};
    }
    if ((scope == "client_roles" && (!editsRole || !command.contains("role"))) ||
        (scope == "client" && command.contains("role") && !editsRole))
        return Json{{"error", "invalid_role"}};
    if (lookup)
    {
        const auto cached = lookup();
        if (cached)
            return *cached;
    }
    if (scope == "udp_probe")
        return operation == "prepare" ? OnControlOwner([&] { return PrepareProbe(initiator, socket); })
                                      : Json{{"error", "unknown_operation"}};
    if (scope == "control_ports")
        return RunPortCommand(command, initiator, nullptr, socket);
    if (scope == "settings")
        return SettingsCommand(command, operation);
    if (scope == "server")
        return ServerCommand(operation);
    if (scope == "session")
        return OnControlOwner([&] { return SessionsCommand(command, operation, initiator, maximumPayload); });
    if (scope != "client" && scope != "client_roles")
        return Json{{"error", "unknown_scope"}};
    if (operation == "list")
        return ListClients(command, initiator, maximumPayload, database);
    if (operation == "capabilities")
        return Json{{"add_request_id", true}, {"client_roles", true}, {"management", 1},
                    {"control_ports", 1}, {"scopes", {"client", "session", "settings", "server", "udp_probe", "control_ports"}}};
    return ChangeClient(command, operation, initiator, maximumPayload, database);
}

Json V2Server::Impl::ListClients(const Json &command, const ClientId *initiator, size_t maximumPayload, ClientStore &database)
{
    Id after{};
    const bool hasCursor = command.contains("after");
    if (hasCursor)
    {
        Bytes bytes;
        if (!Unbase64(command.at("after").get<std::string>(), bytes) || bytes.size() != after.size())
            return Json{{"error", "invalid_cursor"}};
        std::copy(bytes.begin(), bytes.end(), after.begin());
    }
    std::vector<ClientRecord> records;
    if (!database.ListActive(hasCursor ? &after : nullptr, ClientPageSize + 1, records))
        return Json{{"error", "database_unavailable"}};
    const bool hasMore = records.size() > ClientPageSize;
    if (hasMore)
        records.pop_back();
    const auto counts = OnControlOwner([this] {
        std::map<Id, size_t> active;
        for (const auto &session : sessions)
            ++active[session.second->client];
        return active;
    });
    Json rows = Json::array();
    std::string lastId;
    for (const auto &record : records)
    {
        const auto count = counts.find(record.id);
        const auto id = Base64(record.id.data(), record.id.size());
        rows.push_back(Json{{"id", id}, {"name", record.name}, {"limit", record.maxConnections},
                            {"role", ClientRoleName(record.role)}, {"revision", record.revision},
                            {"sessions", count == counts.end() ? 0 : count->second}});
        const auto next = hasMore || rows.size() < records.size() ? Json(id) : Json(nullptr);
        const auto fits = [&]() {
            try
            {
                return Json{{"clients", rows}, {"next", next}}.dump().size() <= maximumPayload;
            }
            catch (const Json::type_error &)
            {
                return false;
            }
        };
        if (initiator && !fits())
        {
            auto &row = rows.back();
            row.erase("name");
            row["name_b64"] = Base64(reinterpret_cast<const uint8_t *>(record.name.data()), record.name.size());
            if (!fits())
            {
                if (rows.size() > 1)
                {
                    rows.erase(rows.size() - 1);
                    return Json{{"clients", std::move(rows)}, {"next", lastId}};
                }
                row = Json{{"id", id}, {"name_unavailable", true}};
            }
        }
        lastId = id;
    }
    return Json{{"clients", std::move(rows)}, {"next", hasMore ? Json(lastId) : Json(nullptr)}};
}

Json V2Server::Impl::ChangeClient(const Json &command, const std::string &operation, const ClientId *initiator,
                                  size_t maximumPayload, ClientStore &database)
{
    std::optional<ClientRole> role;
    if (command.contains("role"))
    {
        if (!command["role"].is_string() || !(role = ParseClientRole(command["role"].get_ref<const std::string &>())))
            return Json{{"error", "invalid_role"}};
    }
    std::optional<uint32_t> limit;
    if (command.contains("limit"))
    {
        const auto &value = command["limit"];
        if (!value.is_number_integer() || value.get<uint64_t>() > std::numeric_limits<uint32_t>::max())
            return Json{{"error", "invalid_limit"}};
        limit = value.get<uint32_t>();
    }
    if (operation == "add" || operation == "add_once")
    {
        ClientRecord record;
        record.name = command.at("name").get<std::string>();
        if (!limit)
            return Json{{"error", "invalid_limit"}};
        record.maxConnections = *limit;
        record.role = role.value_or(ClientRole::User);
        Random(record.id.data(), record.id.size());
        Random(record.secret.data(), record.secret.size());
        Invitation invitation;
        invitation.host = host;
        invitation.portStart = portStart;
        invitation.portEnd = portEnd;
        const auto issued = [&](const ClientRecord &created, const std::string &name, uint16_t first, uint16_t last) {
            Invitation value;
            value.host = name;
            value.portStart = first;
            value.portEnd = last;
            value.serverKey = publicKey;
            value.serverSecret = shared;
            value.clientId = created.id;
            value.clientSecret = created.secret;
            value.controlVersion = uint32_t(first) + 2 <= last ? ControlVersion::V21 : ControlVersion::V20;
            return Json{{"id", Base64(created.id.data(), created.id.size())},
                        {"versioned_invitation", FormatInvitation(value)}};
        };
        if (initiator && operation != "add_once")
            return Json{{"error", "invalid_request"}};
        if (operation == "add_once")
        {
            auto issuanceScope = Base64(publicKey.data(), publicKey.size());
            if (initiator)
                issuanceScope += ":" + AdminOperationKey(*initiator);
            ClientStore::IssuanceFits fits;
            if (initiator)
                fits = [&](const ClientRecord &created, const std::string &name, uint16_t first, uint16_t last) {
                    return issued(created, name, first, last).dump().size() <= maximumPayload;
                };
            const auto error = database.AddOnce(command.at("request_id").get<std::string>(), issuanceScope,
                                             record, invitation.host, invitation.portStart, invitation.portEnd, fits);
            if (!error.empty()) return Json{{"error", error}};
        }
        else if (!database.Add(record)) return Json{{"error", "client_add_failed"}};
        auto result = issued(record, invitation.host, invitation.portStart, invitation.portEnd);
        if (!initiator)
        {
            invitation.serverKey = publicKey;
            invitation.serverSecret = shared;
            invitation.clientId = record.id;
            invitation.clientSecret = record.secret;
            result["invitation"] = FormatInvitation(invitation);
        }
        return result;
    }
    Id id{};
    if (!ReadEncodedId(command.at("id").get<std::string>(), id))
        return Json{{"error", "invalid_id"}};
    ClientRecord existing;
    if (!database.Get(id, existing) || existing.revoked)
        return Json{{"error", "client_not_found"}};
    std::optional<uint64_t> revision;
    if (command.contains("revision"))
    {
        if (!ValidUnsigned(command.at("revision"), std::numeric_limits<int64_t>::max()))
            return Json{{"error", "revision_conflict"}};
        revision = command.at("revision").get<uint64_t>();
        if (*revision > existing.revision ||
            (operation == "revoke" && *revision != existing.revision) ||
            (command.contains("name") && *revision < existing.nameRevision) ||
            (limit && *revision < existing.limitRevision) || (role && *revision < existing.roleRevision))
            return Json{{"error", "revision_conflict"}};
    }
    const auto invalidateTickets = [&] {
        OnControlOwner([&] {
            for (auto ticket = probeTickets.begin(); ticket != probeTickets.end();)
                if (ticket->second.initiator == id)
                    ticket = probeTickets.erase(ticket);
                else
                    ++ticket;
        });
    };
    if (operation == "update")
    {
        if (initiator && id == *initiator && role)
            return Json{{"error", "permission_denied"}};
        std::optional<std::string> name;
        if (command.contains("name"))
            name = command.at("name").get<std::string>();
        if (role && existing.role != *role)
            invalidateTickets();
        if (!database.Update(id, name, limit, role, revision))
            return Json{{"error", "client_update_failed"}};
        return Json{{"ok", true}};
    }
    if (operation != "revoke" && operation != "disconnect")
        return Json{{"error", "unknown_operation"}};
    if (initiator && id == *initiator)
        return Json{{"error", "permission_denied"}};
    if (operation == "revoke")
    {
        invalidateTickets();
        if (!database.Revoke(id, revision))
            return Json{{"error", "client_revoke_failed"}};
    }
    OnControlOwner([&] {
        Revoke3(id);
        for (auto it = sessions.begin(); it != sessions.end();)
        {
            if (it->second->client == id)
            {
                Close(*it->second);
                it = sessions.erase(it);
            }
            else
                ++it;
        }
        Publish();
    });
    return Json{{"ok", true}};
}
}
