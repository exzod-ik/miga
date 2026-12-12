#include "V2ServerInternal.h"

namespace miga::v2
{
int V2Server::SignControlPortUpdate(const std::string &path, const std::string &message)
{
    try
    {
        if (geteuid() != 0 || !miga::v2::Initialize() || message.size() > 512 ||
            message.compare(0, ControlPortDomain.size(), ControlPortDomain) != 0)
            return 1;
        std::ifstream input(path);
        Json config;
        if (!input || !(input >> config) || config.value("protocol", 0) != 2)
            return 1;
        struct Credentials {
            Bytes raw;
            Key privateKey{};
            ~Credentials() {
                if (!raw.empty()) sodium_memzero(raw.data(), raw.size());
                sodium_memzero(privateKey.data(), privateKey.size());
            }
        } credentials;
        const auto directory = config.value("state_directory", std::string("/var/lib/miga"));
        if (!SecureRead(directory + "/identity", credentials.raw, 96))
            return 1;
        Key publicKey{};
        std::copy_n(credentials.raw.begin(), 32, credentials.privateKey.begin());
        std::copy_n(credentials.raw.begin() + 32, 32, publicKey.begin());
        ControlPortSignature proof{};
        if (!SignControlPorts(credentials.privateKey, message, proof) || !VerifyControlPorts(publicKey, message, proof))
            return 1;
        std::cout << Base64(proof.data(), proof.size()) << std::endl;
        return 0;
    }
    catch (const std::exception &)
    {
        return 1;
    }
}

int V2Server::Admin(int argc, char **argv, const std::string &path)
{
    try
    {
        if (argc < 3 || !miga::v2::Initialize())
            return 1;
        Json command{{"scope", argv[1]}, {"operation", argv[2]}};
        const bool clientList = command.at("scope") == "client" && command.at("operation") == "list";
        const bool acceptsRole = command.at("scope") == "client" &&
                                 (command.at("operation") == "add" || command.at("operation") == "update");
        bool singlePage = false;
        for (int index = 3; index < argc; ++index)
        {
            const std::string option = argv[index];
            if (option == "--json")
                continue;
            if (option == "--page" && clientList)
            {
                singlePage = true;
                continue;
            }
            if (option == "--config")
            {
                ++index;
                continue;
            }
            if (index + 1 >= argc)
                return 1;
            const std::string value = argv[++index];
            if (option == "--after" && clientList)
            {
                command["after"] = value;
                singlePage = true;
            }
            else if (option == "--request-id")
            {
                Id request{};
                if (command.contains("request_id") || !ReadAdminId(value, request)) return 1;
                if (command.at("scope") == "client" && command.at("operation") == "add")
                    command["operation"] = "add_once";
                command["request_id"] = value;
            }
            else if (option == "--role" && acceptsRole)
            {
                if (command.contains("role") || !ParseClientRole(value))
                {
                    std::cout << Json{{"error", "invalid_role"}}.dump() << std::endl;
                    return 1;
                }
                command["role"] = value;
            }
            else if (option == "--id")
                command["id"] = value;
            else if (option == "--name")
                command["name"] = value;
            else if (option == "--dns-server")
                command["dns_server"] = value;
            else if (option == "--log-level")
                command["log_level"] = value;
            else if (option == "--after" && command.at("scope") == "session" && command.at("operation") == "list")
                command["after"] = value;
            else if (option == "--limit" || option == "--max-sessions" || option == "--revision" ||
                     (command.at("scope") == "control_ports" && (option == "--first-port" || option == "--last-port")))
            {
                size_t end = 0;
                const auto number = std::stoull(value, &end);
                const bool revision = option == "--revision";
                if (end != value.size() || value.empty() || value[0] == '-' ||
                    number > (revision ? uint64_t{std::numeric_limits<int64_t>::max()} : std::numeric_limits<uint32_t>::max()))
                    return 1;
                command[revision ? "revision" : option == "--limit" ? "limit" :
                        option == "--first-port" ? "first_port" : option == "--last-port" ? "last_port" : "max_sessions"] = number;
            }
            else
                return 1;
        }
        const bool explicitRole = command.contains("role");
        if (explicitRole)
            command["scope"] = "client_roles";
        Json config;
        {
            std::ifstream input(path);
            if (!input || !(input >> config) || config.value("protocol", 0) != 2)
                return 1;
        }
        const auto directory = config.value("state_directory", std::string("/var/lib/miga"));
        const std::string socketPath = directory + "/admin.sock";
        sockaddr_un peer{};
        peer.sun_family = AF_UNIX;
        if (socketPath.size() >= sizeof(peer.sun_path))
            return 1;
        std::strcpy(peer.sun_path, socketPath.c_str());
        std::unique_ptr<Impl> offline;
        bool online = false;
        const auto request = [&]() -> Json {
            if (!offline)
            {
                const int connection = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
                if (connection < 0)
                    return Json{{"error", "admin_connection_unavailable"}};
                if (connect(connection, reinterpret_cast<sockaddr *>(&peer), sizeof(peer)) == 0)
                {
                    online = true;
                    ucred credentials{};
                    socklen_t size = sizeof(credentials);
                    if (getsockopt(connection, SOL_SOCKET, SO_PEERCRED, &credentials, &size) != 0 ||
                        credentials.uid != geteuid())
                    {
                        close(connection);
                        return Json{{"error", "permission_denied"}};
                    }
                    const auto text = command.dump();
                    const auto sent = send(connection, text.data(), text.size(), MSG_NOSIGNAL);
                    pollfd ready{connection, POLLIN, 0};
                    std::vector<char> result(AdminResponseLimit);
                    ssize_t length = -1;
                    if (sent == static_cast<ssize_t>(text.size()) && poll(&ready, 1, 30000) > 0)
                        length = recv(connection, result.data(), result.size(), MSG_TRUNC);
                    close(connection);
                    if (length <= 0 || static_cast<size_t>(length) > result.size())
                        return Json{{"error", "admin_response_unavailable"}};
                    return Json::parse(result.data(), result.data() + length);
                }
                const int connectionError = errno;
                close(connection);
                if (online)
                    return Json{{"error", "admin_connection_lost"}};
                if (explicitRole || (connectionError != ENOENT && connectionError != ECONNREFUSED))
                    return Json{{"error", "admin_connection_unavailable"}};
                offline = std::make_unique<Impl>();
                if (!SecureDirectory(directory))
                    return Json{{"error", "admin_state_unavailable"}};
                offline->stateLock = LockStateDirectory(directory, LOCK_SH);
                if (offline->stateLock < 0 || AdminEndpointInUse(directory, socketPath))
                    return Json{{"error", "admin_connection_unavailable"}};
                offline->configPath = path;
                offline->settings = config;
                offline->directory = directory;
                offline->host = config.at("host").get<std::string>();
                offline->maxSessions = config.value("max_sessions", 64u);
                const auto ports = config.value("control_ports", Json::array({10000, 15000}));
                offline->portStart = ports.at(0).get<uint16_t>();
                offline->portEnd = ports.at(1).get<uint16_t>();
                if (!LoadIdentity(directory, offline->privateKey, offline->publicKey, offline->shared) ||
                    !offline->store.Open(directory + "/clients.sqlite3"))
                    return Json{{"error", "admin_state_unavailable"}};
                offline->envelope = EnvelopeKey(offline->shared);
            }
            return offline->AdminCommand(command, geteuid());
        };
        auto response = request();
        if (explicitRole && response.is_object() && response.value("error", std::string()) == "unknown_scope")
            response = Json{{"error", "client_roles_unavailable"}};
        if (clientList && !(response.is_object() && response.contains("error")))
        {
            if (singlePage && response.is_array())
            {
                if (command.contains("after"))
                    response = Json{{"error", "pagination_unavailable"}};
                else
                    response = Json{{"clients", std::move(response)}, {"next", nullptr}};
            }
            else if (!singlePage && response.is_object())
            {
                std::multimap<std::string, Json> rows;
                std::set<std::string> cursors;
                for (;;)
                {
                    for (auto &row : response.at("clients"))
                        rows.emplace(row.at("name").get<std::string>(), std::move(row));
                    const auto &next = response.at("next");
                    if (next.is_null())
                    {
                        response = Json::array();
                        for (auto &entry : rows)
                            response.push_back(std::move(entry.second));
                        break;
                    }
                    const auto cursor = next.get<std::string>();
                    if (!cursors.insert(cursor).second)
                    {
                        response = Json{{"error", "invalid_cursor"}};
                        break;
                    }
                    command["after"] = cursor;
                    response = request();
                    if (response.is_object() && response.contains("error"))
                        break;
                }
            }
        }
        std::cout << response.dump() << std::endl;
        return response.is_object() && response.contains("error") ? 1 : 0;
    }
    catch (...)
    {
        std::cerr << "admin_command_failed" << std::endl;
        return 1;
    }
}

}
