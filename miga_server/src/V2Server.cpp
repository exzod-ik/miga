#include "V2Server.h"
#include "V2DataRecords.h"
#include "ClientStore.h"
#include "ControlPortSignature.h"
#include "DiagnosticControl.h"
#include "InterfaceIpCache.h"
#include "Logger.h"
#include "ProtocolV2.h"
#include "ProtocolV2Packets.h"
#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <cstdlib>
#include <deque>
#include <string_view>
#include <ctime>
#include <fcntl.h>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <limits>
#include <linux/if_tun.h>
#include <linux/rtnetlink.h>
#include <map>
#include <mutex>
#include <net/if.h>
#include <netdb.h>
#include <nlohmann/json.hpp>
#include <poll.h>
#include <set>
#include <signal.h>
#include <spawn.h>
#include <sodium.h>
#include <sstream>
#include <sys/file.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timex.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>

namespace miga::v2
{
using Json = nlohmann::json;
using Clock = std::chrono::steady_clock;
namespace
{
using ControlRange = std::array<uint16_t, 2>;
constexpr size_t ControlChangeHistory = 32;
constexpr auto ControlChangeLifetime = std::chrono::seconds(30);
constexpr uint8_t ControlEntryHello = 2, ControlEntryReady = 3;
constexpr uint8_t ControlEntryCheck = 4, ControlEntryPath = 5, ControlEntryAck = 6;
constexpr int ClientPageSize = 64;
constexpr size_t SessionAdminQueueLimit = 64;
constexpr size_t SessionAdminCacheLimit = 512;
constexpr auto SessionAdminRetention = std::chrono::minutes(2);
constexpr auto ServerVersion =
#include "../ServerVersion.inc"
    ;

int LogLevel(std::string_view level)
{
    if (level == "debug") return LOGGER_LEVEL_DEBUG;
    if (level == "info") return LOGGER_LEVEL_INFO;
    if (level == "warning") return LOGGER_LEVEL_WARNING;
    if (level == "error") return LOGGER_LEVEL_ERROR;
    return LOGGER_LEVEL_NONE;
}

bool ValidUnsigned(const Json &value, uint64_t maximum)
{
    return value.is_number_integer() && value.get<uint64_t>() <= maximum;
}

std::string AdminOperationKey(const Id &id)
{
    std::array<char, Id{}.size() * 2 + 1> text{};
    sodium_bin2hex(text.data(), text.size(), id.data(), id.size());
    return text.data();
}

bool ReadAdminId(const std::string &value, Id &id)
{
    return value.size() == id.size() * 2 && value.find_first_not_of("0123456789abcdef") == std::string::npos &&
           sodium_hex2bin(id.data(), id.size(), value.data(), value.size(), nullptr, nullptr, nullptr) == 0;
}

bool ReadEncodedId(const std::string &value, Id &id)
{
    Bytes bytes;
    if (!Unbase64(value, bytes) || bytes.size() != id.size())
        return false;
    std::copy(bytes.begin(), bytes.end(), id.begin());
    return true;
}

bool WriteAll(int fd, std::string_view text)
{
    while (!text.empty())
    {
        const auto count = write(fd, text.data(), text.size());
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return false;
        text.remove_prefix(static_cast<size_t>(count));
    }
    return true;
}

std::optional<ControlRange> ReadControlRange(const Json &value)
{
    if (!value.is_array() || value.size() != 2 || !ValidUnsigned(value[0], 65535) ||
        !ValidUnsigned(value[1], 65535))
        return std::nullopt;
    const auto first = value[0].get<uint16_t>(), last = value[1].get<uint16_t>();
    if (first < 1024 || last < first)
        return std::nullopt;
    return ControlRange{first, last};
}

bool IncludesPort(const ControlRange &range, uint16_t port)
{
    return port >= range[0] && port <= range[1];
}

std::string ParentDirectory(const std::string &path)
{
    const auto slash = path.find_last_of('/');
    return slash == std::string::npos ? "." : slash == 0 ? "/" : path.substr(0, slash);
}

bool SaveControlState(const std::string &path, const Json &value)
{
    const auto bytes = value.dump(2) + "\n";
    const int parent = open(ParentDirectory(path).c_str(), O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    if (parent < 0)
        return false;
    std::string temporary = path + ".ports.XXXXXX";
    const int file = mkostemp(temporary.data(), O_CLOEXEC);
    bool saved = false;
    if (file >= 0)
    {
        const bool written = WriteAll(file, bytes) && fsync(file) == 0;
        const bool closed = close(file) == 0;
        saved = written && closed && rename(temporary.c_str(), path.c_str()) == 0 && fsync(parent) == 0;
        if (!saved)
            unlink(temporary.c_str());
    }
    close(parent);
    return saved;
}

bool ValidSessionAdminRequest(const Json &command)
{
    if (!command.is_object() || !command.contains("operation") || !command["operation"].is_string())
        return false;
    const auto &operation = command["operation"].get_ref<const std::string &>();
    const auto scope = command.value("scope", std::string("client"));
    if (scope == "settings")
    {
        if (operation == "get")
            return command.size() == 2;
        if (operation != "set" || !command.contains("revision") || command.size() < 4)
            return false;
        for (const auto &item : command.items())
        {
            const auto &field = item.key();
            if (field == "scope" || field == "operation")
                continue;
            if (field == "revision" && ValidUnsigned(item.value(), std::numeric_limits<int64_t>::max()))
                continue;
            if (field == "max_sessions" && ValidUnsigned(item.value(), 512))
                continue;
            if ((field == "dns_server" || field == "log_level") && item.value().is_string())
                continue;
            return false;
        }
        return true;
    }
    if (scope == "server")
        return command.size() == 2 && (operation == "status" || operation == "version" ||
                                      operation == "network" || operation == "time" || operation == "sync_time");
    if (scope == "udp_probe")
        return command.size() == 2 && operation == "prepare";
    if (scope == "control_ports")
    {
        if (operation == "get")
            return command.size() == 2;
        if (operation == "status" || operation == "package")
        {
            Id id{};
            return command.size() == 3 && command.contains("id") && command["id"].is_string() &&
                   ReadAdminId(command["id"].get_ref<const std::string &>(), id);
        }
        if (operation != "begin" && operation != "check")
            return false;
        const bool begin = operation == "begin";
        return command.size() == (begin ? 5u : 4u) && command.contains("first_port") &&
               command.contains("last_port") &&
               ReadControlRange(Json::array({command["first_port"], command["last_port"]})).has_value() &&
               (!begin || (command.contains("revision") &&
                           ValidUnsigned(command["revision"], std::numeric_limits<int64_t>::max())));
    }
    if (scope == "session")
        return (operation == "list" && (command.size() == 2 || (command.size() == 3 &&
                command.contains("after") && command["after"].is_string()))) ||
               (operation == "disconnect" && command.size() == 3 && command.contains("id") &&
                command["id"].is_string());
    if (scope != "client")
        return false;
    const bool add = operation == "add";
    const bool update = operation == "update";
    const bool target = update || operation == "disconnect" || operation == "revoke";
    const bool list = operation == "list";
    if (!add && !target && !list && operation != "capabilities")
        return false;
    if ((add && (!command.contains("name") || !command.contains("limit"))) ||
        (target && !command.contains("id")))
        return false;
    for (auto item = command.begin(); item != command.end(); ++item)
    {
        const auto &field = item.key();
        if (field == "operation" || field == "scope")
            continue;
        if (item->is_string() && ((target && field == "id") || (list && field == "after") ||
                                  ((add || update) && (field == "name" || field == "role"))))
            continue;
        if ((add || update) && field == "limit" && ValidUnsigned(*item, std::numeric_limits<uint32_t>::max()))
            continue;
        if ((update || operation == "revoke") && field == "revision" &&
            ValidUnsigned(*item, std::numeric_limits<int64_t>::max()))
            continue;
        return false;
    }
    return true;
}
constexpr size_t AdminResponseLimit = 128 * 1024;
constexpr int64_t ServicePeriodSeconds = 86400;
constexpr uint32_t BusyRetryHintMs = 5000;

int64_t BootSeconds()
{
    timespec ticks{};
    return clock_gettime(CLOCK_BOOTTIME, &ticks) == 0 ? ticks.tv_sec : -1;
}

std::string TextIp(uint32_t host)
{
    in_addr address{htonl(host)};
    char text[INET_ADDRSTRLEN]{};
    return inet_ntop(AF_INET, &address, text, sizeof(text)) ? text : "";
}
int Command(std::vector<std::string> arguments, std::string *output, int input = -1)
{
    if (arguments.empty())
        return -1;
    static std::atomic<Clock::duration::rep> firewallRetry{}, conntrackRetry{}, interfaceRetry{}, otherRetry{};
    auto &retry = (arguments[0] == "iptables" || arguments[0] == "iptables-restore") ? firewallRetry :
                  arguments[0] == "conntrack" ? conntrackRetry :
                  arguments[0] == "ip" ? interfaceRetry : otherRetry;
    if (Clock::now().time_since_epoch().count() < retry.load(std::memory_order_relaxed))
        return -1;
    if (arguments[0] == "iptables")
    {
        const auto wait = std::find(arguments.begin(), arguments.end(), "-w");
        if (wait != arguments.end() && (wait + 1 == arguments.end() || (wait + 1)->front() == '-'))
            arguments.insert(wait + 1, "5");
    }
    std::vector<char *> argv;
    for (auto &argument : arguments)
        argv.push_back(argument.data());
    argv.push_back(nullptr);
    int descriptors[2]{-1, -1};
    if (output && pipe2(descriptors, O_CLOEXEC) != 0)
        return -1;
    if (output)
    {
        output->clear();
        fcntl(descriptors[0], F_SETFL, O_NONBLOCK);
    }
    const int null = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (null < 0)
    {
        if (output)
        {
            close(descriptors[0]);
            close(descriptors[1]);
        }
        return -1;
    }
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attributes;
    posix_spawn_file_actions_init(&actions);
    posix_spawnattr_init(&attributes);
    posix_spawn_file_actions_adddup2(&actions, input >= 0 ? input : null, STDIN_FILENO);
    posix_spawn_file_actions_adddup2(&actions, null, STDERR_FILENO);
    posix_spawn_file_actions_adddup2(&actions, output ? descriptors[1] : null, STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&actions, null);
    if (output)
    {
        posix_spawn_file_actions_addclose(&actions, descriptors[0]);
        posix_spawn_file_actions_addclose(&actions, descriptors[1]);
    }
    posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETPGROUP);
    posix_spawnattr_setpgroup(&attributes, 0);
    pid_t process = -1;
    const int spawned = posix_spawnp(&process, argv[0], &actions, &attributes, argv.data(), environ);
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attributes);
    close(null);
    if (output)
        close(descriptors[1]);
    if (spawned != 0)
    {
        if (output)
            close(descriptors[0]);
        retry.store((Clock::now() + std::chrono::seconds(30)).time_since_epoch().count(), std::memory_order_relaxed);
        return -1;
    }
    const auto deadline = Clock::now() + std::chrono::seconds(5);
    bool failed = false, complete = false;
    int status = 0;
    std::array<char, 4096> buffer;
    while (!failed)
    {
        if (output)
            for (;;)
            {
                const auto count = read(descriptors[0], buffer.data(), buffer.size());
                if (count < 0 && errno == EINTR)
                    continue;
                if (count < 0 && errno != EAGAIN && errno != EWOULDBLOCK)
                    failed = true;
                if (count <= 0)
                    break;
                if (output->size() + static_cast<size_t>(count) > 4 * 1024 * 1024)
                {
                    failed = true;
                    break;
                }
                output->append(buffer.data(), static_cast<size_t>(count));
            }
        const auto waited = waitpid(process, &status, WNOHANG);
        if (waited == process)
        {
            complete = true;
            break;
        }
        if (waited < 0 && errno != EINTR)
        {
            failed = true;
            break;
        }
        if (Clock::now() >= deadline)
        {
            failed = true;
            break;
        }
        pollfd descriptor{output ? descriptors[0] : -1, POLLIN, 0};
        poll(&descriptor, 1, 20);
    }
    if (!complete)
    {
        kill(-process, SIGKILL);
        while (waitpid(process, &status, 0) < 0)
            if (errno != EINTR)
                break;
    }
    if (complete && output)
        for (;;)
        {
            const auto count = read(descriptors[0], buffer.data(), buffer.size());
            if (count < 0 && errno == EINTR)
                continue;
            if (count <= 0)
                break;
            if (output->size() + static_cast<size_t>(count) > 4 * 1024 * 1024)
            {
                failed = true;
                break;
            }
            output->append(buffer.data(), static_cast<size_t>(count));
        }
    if (output)
        close(descriptors[0]);
    if (failed)
    {
        retry.store((Clock::now() + std::chrono::seconds(30)).time_since_epoch().count(), std::memory_order_relaxed);
        return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
bool RunCommand(const std::vector<std::string> &arguments)
{
    return Command(arguments, nullptr) == 0;
}
bool Capture(const std::vector<std::string> &arguments, std::string &output)
{
    return Command(arguments, &output) == 0;
}
bool RuleTokens(const std::string &line, std::vector<std::string> &arguments)
{
    arguments.clear();
    std::string token;
    char quote = 0;
    bool escaped = false, started = false;
    for (const char value : line)
    {
        if (escaped)
        {
            token += value;
            escaped = false;
            started = true;
            continue;
        }
        if (value == '\\' && quote != '\'')
        {
            escaped = true;
            continue;
        }
        if (quote)
        {
            if (value == quote)
                quote = 0;
            else
                token += value;
            started = true;
            continue;
        }
        if (value == '\'' || value == '"')
        {
            quote = value;
            started = true;
            continue;
        }
        if (value == ' ' || value == '\t')
        {
            if (started)
            {
                arguments.push_back(token);
                token.clear();
                started = false;
            }
        }
        else
        {
            token += value;
            started = true;
        }
    }
    if (quote || escaped)
        return false;
    if (started)
        arguments.push_back(token);
    return true;
}
bool RemoveHooks(const std::string &table, const std::string &parent, const std::string &target)
{
    std::string rules;
    if (!Capture({"iptables", "-w", "-t", table, "-S", parent}, rules))
        return false;
    std::istringstream lines(rules);
    std::string line;
    while (std::getline(lines, line))
    {
        std::vector<std::string> arguments;
        if (!RuleTokens(line, arguments))
            return false;
        if (arguments.size() < 4 || arguments[0] != "-A" || arguments[1] != parent)
            continue;
        bool own = false;
        for (size_t i = 2; i + 1 < arguments.size(); ++i)
            if (arguments[i] == "-j" && arguments[i + 1] == target)
                own = true;
        if (!own)
            continue;
        arguments[0] = "-D";
        arguments.insert(arguments.begin(), {"iptables", "-w", "-t", table});
        if (!RunCommand(arguments))
            return false;
    }
    return true;
}
bool RemovePortRule(uint16_t port, const std::string &target)
{
    if (RunCommand({"iptables", "-w", "-D", "MIGA_V2_UDP", "-p", "udp", "--dport", std::to_string(port), "-j", target}))
        return true;
    std::string rules;
    if (!Capture({"iptables", "-w", "-S", "MIGA_V2_UDP"}, rules))
        return false;
    std::istringstream lines(rules);
    std::string line;
    while (std::getline(lines, line))
    {
        std::vector<std::string> arguments;
        if (!RuleTokens(line, arguments))
            return false;
        bool matchingPort = false, matchingTarget = false;
        for (size_t i = 0; i + 1 < arguments.size(); ++i)
        {
            if (arguments[i] == "--dport" && arguments[i + 1] == std::to_string(port))
                matchingPort = true;
            if (arguments[i] == "-j" && arguments[i + 1] == target)
                matchingTarget = true;
        }
        if (matchingPort && matchingTarget)
            return false;
    }
    return true;
}
bool SecureDirectory(const std::string &path)
{
    struct stat info{};
    if (lstat(path.c_str(), &info) == 0)
        return S_ISDIR(info.st_mode) && info.st_uid == geteuid() && (info.st_mode & 0077) == 0;
    if (errno != ENOENT)
        return false;
    if (mkdir(path.c_str(), 0700) == 0)
        return true;
    return errno == EEXIST && lstat(path.c_str(), &info) == 0 && S_ISDIR(info.st_mode) &&
           info.st_uid == geteuid() && (info.st_mode & 0077) == 0;
}

int LockStateDirectory(const std::string &directory, int operation)
{
    const int fd = open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0 && flock(fd, operation | LOCK_NB) == 0)
        return fd;
    if (fd >= 0)
        close(fd);
    return -1;
}

bool AdminEndpointInUse(const std::string &directory, const std::string &socketPath)
{
    const std::unique_ptr<char, decltype(&std::free)> resolved(realpath(directory.c_str(), nullptr), std::free);
    std::ifstream sockets("/proc/net/unix");
    std::string line;
    if (!resolved || !std::getline(sockets, line))
        return true;
    const std::string absolute = std::string(resolved.get()) + "/admin.sock";
    while (std::getline(sockets, line))
    {
        std::istringstream fields(line);
        std::string value;
        for (int i = 0; i < 7; ++i)
            fields >> value;
        if (std::getline(fields >> std::ws, value) && (value == socketPath || value == absolute))
            return true;
    }
    return !sockets.eof();
}
bool SecureRead(const std::string &path, Bytes &bytes, size_t expected)
{
    int file = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (file < 0)
        return false;
    struct stat info{};
    bool valid = fstat(file, &info) == 0 && S_ISREG(info.st_mode) && info.st_uid == geteuid() &&
                 (info.st_mode & 0077) == 0 && info.st_size == static_cast<off_t>(expected);
    bytes.resize(expected);
    size_t offset = 0;
    while (valid && offset < expected)
    {
        const auto count = read(file, bytes.data() + offset, expected - offset);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
        {
            valid = false;
            break;
        }
        offset += static_cast<size_t>(count);
    }
    close(file);
    return valid;
}
bool PortRecoveryPending(const std::string &directory)
{
    struct stat marker{};
    return lstat((directory + "/.miga-control-ports.journal").c_str(), &marker) == 0 || errno != ENOENT;
}

bool LoadIdentity(const std::string &directory, Key &privateKey, Key &publicKey, Key &shared)
{
    Bytes bytes;
    const std::string path = directory + "/identity";
    struct stat info{};
    if (lstat(path.c_str(), &info) == 0)
    {
        if (!SecureRead(path, bytes, 96))
            return false;
        std::copy_n(bytes.begin(), 32, privateKey.begin());
        std::copy_n(bytes.begin() + 32, 32, publicKey.begin());
        std::copy_n(bytes.begin() + 64, 32, shared.begin());
        return true;
    }
    if (errno != ENOENT || !NoiseHandshake::GenerateKeypair(privateKey, publicKey))
        return false;
    Random(shared.data(), shared.size());
    bytes.insert(bytes.end(), privateKey.begin(), privateKey.end());
    bytes.insert(bytes.end(), publicKey.begin(), publicKey.end());
    bytes.insert(bytes.end(), shared.begin(), shared.end());
    const std::string temporary = directory + "/identity.new";
    const int file = open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (file < 0)
        return false;
    const bool written =
        write(file, bytes.data(), bytes.size()) == static_cast<ssize_t>(bytes.size()) && fsync(file) == 0;
    const bool closed = close(file) == 0;
    if (!written || !closed || link(temporary.c_str(), path.c_str()) != 0)
    {
        unlink(temporary.c_str());
        return false;
    }
    unlink(temporary.c_str());
    const int parent = open(directory.c_str(), O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    const bool durable = parent >= 0 && fsync(parent) == 0;
    if (parent >= 0)
        close(parent);
    return durable;
}
bool SamePeer(const sockaddr_in &a, const sockaddr_in &b)
{
    return a.sin_addr.s_addr == b.sin_addr.s_addr && a.sin_port == b.sin_port;
}
bool Equal(const Key &a, const Key &b)
{
    uint32_t result = 0;
    for (size_t i = 0; i < a.size(); ++i)
        result |= a[i] ^ b[i];
    return result == 0;
}
int BindPort(uint16_t port, int receiveBytes = 256 * 1024, uint32_t address = INADDR_ANY)
{
    const int descriptor = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (descriptor < 0)
        return -1;
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_port = htons(port);
    local.sin_addr.s_addr = address;
    const int discovery = IP_PMTUDISC_DONT;
    const int buffer = receiveBytes / 2;
    int actual = 0;
    socklen_t optionLength = sizeof(actual);
    if (setsockopt(descriptor, IPPROTO_IP, IP_MTU_DISCOVER, &discovery, sizeof(discovery)) != 0 ||
        setsockopt(descriptor, SOL_SOCKET, SO_RCVBUF, &buffer, sizeof(buffer)) != 0 ||
        getsockopt(descriptor, SOL_SOCKET, SO_RCVBUF, &actual, &optionLength) != 0 ||
        (actual < receiveBytes && setsockopt(descriptor, SOL_SOCKET, SO_RCVBUFFORCE, &buffer, sizeof(buffer)) != 0) ||
        getsockopt(descriptor, SOL_SOCKET, SO_RCVBUF, &actual, &optionLength) != 0 ||
        bind(descriptor, reinterpret_cast<sockaddr *>(&local), sizeof(local)) != 0)
    {
        const int error = errno;
        close(descriptor);
        errno = error;
        return -1;
    }
    if (actual < receiveBytes) {
        close(descriptor);
        errno = ENOBUFS;
        return -1;
    }
    return descriptor;
}
size_t AdminRouteDatagramLimit(int data, uint16_t localPort, const sockaddr_in &peer)
{
    const int route = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (route < 0)
        return MaxAdminDatagram;
    struct
    {
        nlmsghdr header;
        rtmsg message;
        std::array<uint8_t, 64> attributes;
    } request{};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(rtmsg));
    request.header.nlmsg_type = RTM_GETROUTE;
    request.header.nlmsg_flags = NLM_F_REQUEST;
    request.header.nlmsg_seq = 1;
    request.message.rtm_family = AF_INET;
    request.message.rtm_dst_len = 32;
    const auto add = [&](int type, const auto &value) {
        auto *attribute = reinterpret_cast<rtattr *>(reinterpret_cast<char *>(&request) +
                                                     NLMSG_ALIGN(request.header.nlmsg_len));
        attribute->rta_type = type;
        attribute->rta_len = RTA_LENGTH(sizeof(value));
        std::memcpy(RTA_DATA(attribute), &value, sizeof(value));
        request.header.nlmsg_len = NLMSG_ALIGN(request.header.nlmsg_len) + RTA_SPACE(sizeof(value));
    };
    add(RTA_DST, peer.sin_addr.s_addr);
    sockaddr_in local{};
    socklen_t localLength = sizeof(local);
    if (getsockname(data, reinterpret_cast<sockaddr *>(&local), &localLength) == 0 && local.sin_addr.s_addr)
    {
        request.message.rtm_src_len = 32;
        add(RTA_SRC, local.sin_addr.s_addr);
    }
    add(RTA_IP_PROTO, uint8_t{IPPROTO_UDP});
    add(RTA_SPORT, htons(localPort));
    add(RTA_DPORT, peer.sin_port);

    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    int count = 0;
    alignas(nlmsghdr) std::array<char, 4096> bytes{};
    if (sendto(route, &request, request.header.nlmsg_len, MSG_DONTWAIT,
               reinterpret_cast<const sockaddr *>(&kernel), sizeof(kernel)) ==
        static_cast<ssize_t>(request.header.nlmsg_len))
    {
        sockaddr_nl sender{};
        socklen_t senderLength = sizeof(sender);
        const auto received = recvfrom(route, bytes.data(), bytes.size(), MSG_DONTWAIT | MSG_TRUNC,
                                       reinterpret_cast<sockaddr *>(&sender), &senderLength);
        if (received > 0 && received <= static_cast<ssize_t>(bytes.size()) && sender.nl_pid == 0)
            count = static_cast<int>(received);
    }
    close(route);
    uint32_t mtu = 0;
    int interfaceIndex = 0;
    for (auto *header = reinterpret_cast<nlmsghdr *>(bytes.data()); NLMSG_OK(header, count);
         header = NLMSG_NEXT(header, count))
    {
        if (header->nlmsg_type != RTM_NEWROUTE || header->nlmsg_seq != 1 || header->nlmsg_len < NLMSG_LENGTH(sizeof(rtmsg)))
            continue;
        const auto *message = static_cast<const rtmsg *>(NLMSG_DATA(header));
        int length = RTM_PAYLOAD(header);
        for (auto *attribute = RTM_RTA(message); RTA_OK(attribute, length); attribute = RTA_NEXT(attribute, length))
        {
            if (attribute->rta_type == RTA_OIF && RTA_PAYLOAD(attribute) >= sizeof(interfaceIndex))
                std::memcpy(&interfaceIndex, RTA_DATA(attribute), sizeof(interfaceIndex));
            if (attribute->rta_type == RTA_METRICS)
            {
                int metricsLength = RTA_PAYLOAD(attribute);
                for (auto *metric = static_cast<const rtattr *>(RTA_DATA(attribute)); RTA_OK(metric, metricsLength);
                     metric = RTA_NEXT(metric, metricsLength))
                    if (metric->rta_type == RTAX_MTU && RTA_PAYLOAD(metric) >= sizeof(mtu))
                        std::memcpy(&mtu, RTA_DATA(metric), sizeof(mtu));
            }
        }
        break;
    }
    size_t ceiling = mtu ? mtu : MaxAdminDatagram + 28;
    ifreq link{};
    link.ifr_ifindex = interfaceIndex;
    if (interfaceIndex > 0 && ioctl(data, SIOCGIFNAME, &link) == 0 && ioctl(data, SIOCGIFMTU, &link) == 0 &&
        link.ifr_mtu > 0)
        ceiling = std::min(ceiling, static_cast<size_t>(link.ifr_mtu));
    return ceiling > 28 ? std::min(ceiling - 28, MaxAdminDatagram) : 0;
}

constexpr size_t ProbeMinSize = 384, ProbeMaxSize = 768;
constexpr size_t ProbeTagSize = crypto_auth_hmacsha256_BYTES;

Key ProbeTag(const Key &key, uint8_t direction, const uint8_t *data, size_t size, const Key *requestTag = nullptr)
{
    crypto_auth_hmacsha256_state state;
    crypto_auth_hmacsha256_init(&state, key.data(), key.size());
    crypto_auth_hmacsha256_update(&state, &direction, 1);
    if (requestTag)
        crypto_auth_hmacsha256_update(&state, requestTag->data(), requestTag->size());
    crypto_auth_hmacsha256_update(&state, data, size);
    Key tag;
    crypto_auth_hmacsha256_final(&state, tag.data());
    sodium_memzero(&state, sizeof(state));
    return tag;
}

bool Send(int descriptor, const sockaddr_in &peer, const Bytes &bytes)
{
    return !bytes.empty() &&
           sendto(descriptor, bytes.data(), bytes.size(), MSG_NOSIGNAL, reinterpret_cast<const sockaddr *>(&peer),
                  sizeof(peer)) == static_cast<ssize_t>(bytes.size());
}
}
struct Bucket
{
    double tokens = 0;
    Clock::time_point updated{};
    bool Take(double rate, double capacity, Clock::time_point now)
    {
        if (updated == Clock::time_point{})
            tokens = capacity;
        else
            tokens = std::min(capacity, tokens + std::chrono::duration<double>(now - updated).count() * rate);
        updated = now;
        if (tokens < 1)
            return false;
        tokens -= 1;
        return true;
    }
};

class V2Server::Impl
{
  public:
    struct Socket
    {
        int fd = -1;
        uint16_t port = 0;
        uint32_t diagnosticIdentity = 0;
        Key challenge{};
        SessionKeys keys{};
        ReplayWindow replay, adminReplay;
        uint64_t outputCounter = 0, adminOutputCounter = 0;
        Id adminSession{};
        uint64_t adminGeneration = 0;
        Bucket adminRate;
        Clock::time_point created = Clock::now();
        sockaddr_in peer{};
        bool bound = false;
        std::atomic<int64_t> received{0};
        std::atomic<uint64_t> accepted{0};
        std::atomic<bool> enabled{false};
        std::atomic<uint32_t> inFlight{0};
        ~Socket()
        {
            if (fd >= 0)
                close(fd);
        }
    };
    struct Session
    {
        Id id{}, client{};
        ControlVersion version = ControlVersion::V20;
        Key handshake{};
        std::shared_ptr<Socket> active, pending;
        std::map<uint32_t, uint32_t> addresses;
        Clock::time_point activity = Clock::now();
        struct Cached
        {
            Bytes input, output;
            sockaddr_in peer{};
            Clock::time_point until{};
        };
        std::map<Id, Cached> replies;
        sockaddr_in controlPeer{};
        int controlFd = -1;
        uint16_t bindReplyPort = 0;
        uint64_t generation = 0;
        uint32_t diagnosticIdentity = 0;
    };
    struct Quarantine
    {
        std::shared_ptr<Socket> socket;
        Clock::time_point until;
        bool dropped = false;
        Clock::time_point retryAt{};
    };
    struct AddressQuarantine
    {
        uint32_t address;
        Clock::time_point until;
        bool cleaned;
        Clock::time_point retryAt{};
    };
    struct FirstReply
    {
        Bytes fingerprint, response;
        sockaddr_in peer{};
        Clock::time_point until;
        uint16_t bootstrapPort;
        uint16_t busyReason = 0;
    };
    Json settings;
    ClientStore store;
    Key privateKey{}, publicKey{}, shared{}, envelope{}, schedule{};
    uint16_t portStart = 10000, portEnd = 15000;
    uint64_t controlRevision = 0;
    uint32_t maxSessions = 64, subnet = 0;
    uint32_t listenAddress = INADDR_ANY;
    int (*bindSessionPort)(uint16_t, int, uint32_t) = BindPort;
    std::string directory, host, interface, cidr, adminPath;
    int tun = -1, admin = -1, stateLock = -1;
    bool adminBound = false;
    struct LocalAdminRequest
    {
        Clock::time_point deadline;
        uid_t uid;
    };
    std::map<int, LocalAdminRequest> adminPending;
    struct RemoteAdminRequest
    {
        std::shared_ptr<Socket> socket;
        AdminRecord record;
        Clock::time_point received;
    };
    struct RemoteAdminResult
    {
        Json command, result;
        Clock::time_point until;
        Id probe;
        size_t maximumPayload;
    };
    std::mutex adminQueueMutex;
    std::deque<RemoteAdminRequest> adminQueue;
    std::map<std::pair<std::optional<Id>, Id>, RemoteAdminResult> adminResults;
    std::unique_ptr<ClientStore> adminStore;
    std::mutex adminWorkMutex;
    std::condition_variable adminWorkReady;
    std::deque<std::function<void()>> adminWork;
    std::function<void()> controlWork;
    std::thread adminWorker;
    int adminWake = -1;
    std::atomic<bool> adminStopping{false};
    std::atomic<bool> adminStopped{false};
    std::future<bool> timeSync;
    std::string timeSyncResult = "idle";
    std::atomic<bool> dnsReconcilePending{false};
    Clock::time_point nextDnsReconcile{};
    uint64_t controlReadyDelayMs = 0;
    uint64_t maintenanceDurationMs = 0;
    DiagnosticControl diagnostics;
    uint16_t diagnosticFirewallPort = 0;
    InterfaceIpCache interfaceIp;
    std::map<uint16_t, int> controls;
    std::set<uint16_t> ordinaryControls;
    std::set<ControlRange> controlFirewallRanges;
    struct ControlChange
    {
        struct PortProof
        {
            Key request{}, responseTag{};
            sockaddr_in peer{};
            Bytes response;
            bool acknowledged = false;
        };
        ControlRange range;
        Clock::time_point expires;
        Id ticket{};
        Key key{};
        Key hello{}, ready{};
        sockaddr_in peer{};
        Bytes response;
        std::weak_ptr<Socket> socket;
        std::map<uint16_t, PortProof> proofs;
        int updateLock = -1;
        bool acknowledged = false;
        Json EntryTicket() const
        {
            auto ports = Json::array();
            for (const auto &proof : proofs)
                ports.push_back(proof.first);
            return Json{{"bootstrap_port", range[0]}, {"scheduled_ports", std::move(ports)},
                        {"id", Base64(ticket.data(), ticket.size())}, {"key", Base64(key.data(), key.size())}};
        }
        ~ControlChange()
        {
            sodium_memzero(key.data(), key.size());
            if (updateLock >= 0)
                close(updateLock);
        }
    };
    std::unique_ptr<ControlChange> controlChange;
    Json controlHistory = Json::array();
    bool pingPortCarriesControl = false;
    std::string serviceBoot;
    int64_t serviceBase = 0, serviceTick = 0;
    int64_t (*serviceTicks)() = BootSeconds;
    Bucket bootstrapBucket;
    struct ProbeTicket {
        Key key{};
        Clock::time_point expires;
        std::optional<ClientId> initiator;
        std::weak_ptr<Socket> socket;
        ~ProbeTicket() { sodium_memzero(key.data(), key.size()); }
    };
    std::map<Id, ProbeTicket> probeTickets;
    struct Challenge {
        Key token;
        sockaddr_in peer;
        Clock::time_point until;
        uint16_t port;
        uint64_t serviceTime = 0;
    };
    std::map<std::pair<Id, Id>, Challenge> challenges;
    std::map<Id, std::unique_ptr<Session>> sessions;
    std::unordered_map<uint32_t, Session *> destinations;
    std::set<uint32_t> allocated;
    std::deque<Quarantine> quarantine;
    std::map<uint16_t, Clock::time_point> occupiedRetiredPorts;
    std::deque<AddressQuarantine> retiredAddresses;
    std::map<std::pair<Id, Id>, FirstReply> firstReplies;
    std::map<std::pair<Id, Id>, FirstReply> busyReplies;
    std::map<Id, Bucket> clientBuckets;
    std::unordered_map<uint32_t, Bucket> ipBuckets;
    Bucket globalBucket;
    Clock::time_point nextMaintenance{};
    bool firewall = false;
    Logger logger;
    std::atomic<uint64_t> udpSendErrors{0}, udpReceiveErrors{0}, tunWriteErrors{0}, tunReadErrors{0};
    std::atomic<int> lastUdpSendError{0}, lastUdpReceiveError{0}, lastTunWriteError{0}, lastTunReadError{0};
    struct DataRoute
    {
        std::shared_ptr<Socket> socket;
        uint32_t client;
    };
    struct DataSnapshot
    {
        std::vector<std::shared_ptr<Socket>> sockets;
        std::unordered_map<uint32_t, DataRoute> routes;
    };
    bool dataSnapshotDirty = false;
    std::shared_ptr<const DataSnapshot> dataSnapshot = std::make_shared<DataSnapshot>();
    std::atomic<bool> dataRunning{false};
    std::thread dataWorker;
    std::string configPath;
    const char *settingsUpdateLockPath = "/run/miga-update.lock";

    ~Impl()
    {
        dataRunning = false;
        if (dataWorker.joinable())
            dataWorker.join();
        std::atomic_store(&dataSnapshot, std::shared_ptr<const DataSnapshot>(std::make_shared<DataSnapshot>()));
        diagnostics.Stop();
        if (diagnosticFirewallPort) {
            const auto port = std::to_string(diagnosticFirewallPort);
            const bool unhooked = RunCommand({"iptables", "-w", "-D", "INPUT", "-p", "tcp", "--dport", port, "-j", "MIGA_V2_UDP"});
            const bool removed = RunCommand({"iptables", "-w", "-D", "MIGA_V2_UDP", "-p", "tcp", "--dport", port, "-j", "ACCEPT"});
            if (!unhooked || !removed)
                logger.log(LOGGER_LEVEL_WARNING, "diagnostics_firewall_remove_failed");
        }
        interfaceIp.Stop();
        for (auto &entry : sessions)
            Close(*entry.second);
        for (auto &entry : controls)
        {
            close(entry.second);
            Allow(entry.first, false);
        }
        for (auto &entry : quarantine)
        {
            Drop(entry.socket->port, true);
            Allow(entry.socket->port, false);
        }
        if (admin >= 0)
        {
            for (const auto &entry : adminPending)
                close(entry.first);
            close(admin);
            if (adminBound)
                unlink(adminPath.c_str());
        }
        if (tun >= 0)
            close(tun);
        if (stateLock >= 0)
            close(stateLock);
    }
    bool Allow(uint16_t port, bool add)
    {
        if (!firewall)
            return false;
        const std::string value = std::to_string(port);
        if (add)
        {
            if (RunCommand({"iptables", "-w", "-C", "MIGA_V2_UDP", "-p", "udp", "--dport", value, "-j", "ACCEPT"}))
                return true;
            return RunCommand(
                {"iptables", "-w", "-I", "MIGA_V2_UDP", "1", "-p", "udp", "--dport", value, "-j", "ACCEPT"});
        }
        return RemovePortRule(port, "ACCEPT");
    }
    bool Drop(uint16_t port, bool add)
    {
        if (!firewall)
            return false;
        const std::string value = std::to_string(port);
        if (add && RunCommand({"iptables", "-w", "-C", "MIGA_V2_UDP", "-p", "udp", "--dport", value, "-j", "DROP"}))
            return true;
        if (!add)
            return RemovePortRule(port, "DROP");
        return RunCommand({"iptables", "-w", "-I", "MIGA_V2_UDP", "-p", "udp", "--dport", value, "-j", "DROP"});
    }
    bool SetupFirewall()
    {
        for (const auto *chain : {"MIGA_V2_UDP", "MIGA_V2_FORWARD"})
        {
            RunCommand({"iptables", "-w", "-N", chain});
            if (!RunCommand({"iptables", "-w", "-F", chain}))
                return false;
        }
        for (const auto *chain : {"MIGA_V2_NAT", "MIGA_V2_DNS"})
        {
            RunCommand({"iptables", "-w", "-t", "nat", "-N", chain});
            if (!RunCommand({"iptables", "-w", "-t", "nat", "-F", chain}))
                return false;
        }
        if (!RemoveHooks("filter", "INPUT", "MIGA_V2_UDP") || !RemoveHooks("filter", "FORWARD", "MIGA_V2_FORWARD") ||
            !RemoveHooks("nat", "POSTROUTING", "MIGA_V2_NAT") || !RemoveHooks("nat", "PREROUTING", "MIGA_V2_DNS"))
            return false;
        if (!RunCommand({"iptables", "-w", "-I", "INPUT", "1", "-p", "udp", "-j", "MIGA_V2_UDP"}) ||
            !SetControlRangeDrop({portStart, portEnd}, true) ||
            !RunCommand({"iptables", "-w", "-t", "nat", "-A", "POSTROUTING", "-j", "MIGA_V2_NAT"}) ||
            !RunCommand({"iptables", "-w", "-t", "nat", "-A", "MIGA_V2_NAT", "-s", cidr, "-o", interface, "-j",
                         "MASQUERADE"}) ||
            !RunCommand({"iptables", "-w", "-t", "nat", "-A", "PREROUTING", "-j", "MIGA_V2_DNS"}) ||
            !RunCommand({"iptables", "-w", "-A", "MIGA_V2_FORWARD", "-i", "tun_miga", "-s", cidr, "-o", interface, "-j",
                         "ACCEPT"}) ||
            !RunCommand({"iptables", "-w", "-A", "MIGA_V2_FORWARD", "-i", interface, "-d", cidr, "-o", "tun_miga", "-m",
                         "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"}) ||
            !RunCommand({"iptables", "-w", "-I", "FORWARD", "1", "-j", "MIGA_V2_FORWARD"}))
            return false;
        const std::string dns = settings.value("dns_server", std::string());
        if (!dns.empty())
        {
            in_addr server{};
            if (inet_pton(AF_INET, dns.c_str(), &server) != 1 ||
                !RunCommand({"iptables", "-w", "-t", "nat", "-A", "MIGA_V2_DNS", "-i", "tun_miga", "-s", cidr, "-p",
                             "udp", "--dport", "53", "-j", "DNAT", "--to-destination", dns}))
                return false;
        }
        else
        {
            for (const auto *subnet : {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"})
                if (!RunCommand({"iptables", "-w", "-t", "nat", "-A", "MIGA_V2_DNS", "-i", "tun_miga", "-s", cidr,
                                 "-d", subnet, "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", "8.8.8.8"}))
                    return false;
        }
        const auto diagnosticSettings = settings.value("diagnostics", Json::object());
        const auto diagnosticPort = diagnosticSettings.is_object() ? diagnosticSettings.value("port", 47900) : 47900;
        if (diagnosticPort < 0 || diagnosticPort > 65535) return false;
        if (diagnosticPort > 0) {
            if (!RunCommand({"iptables", "-w", "-A", "MIGA_V2_UDP", "-p", "tcp", "--dport", std::to_string(diagnosticPort), "-j", "ACCEPT"})) return false;
            diagnosticFirewallPort = static_cast<uint16_t>(diagnosticPort);
            if (!RunCommand({"iptables", "-w", "-I", "INPUT", "1", "-p", "tcp", "--dport", std::to_string(diagnosticPort), "-j", "MIGA_V2_UDP"})) return false;
        }
        firewall = true;
        return true;
    }
    bool Conntrack(uint32_t address)
    {
        RunCommand({"conntrack", "-D", "-s", TextIp(address)});
        RunCommand({"conntrack", "-D", "-d", TextIp(address)});
        std::string source, destination;
        return Capture({"conntrack", "-L", "-s", TextIp(address)}, source) && source.empty() &&
               Capture({"conntrack", "-L", "-d", TextIp(address)}, destination) && destination.empty();
    }
    uint32_t Address(Session &session, uint32_t local)
    {
        const auto known = session.addresses.find(local);
        if (known != session.addresses.end())
            return known->second;
        if (local == 0 || session.addresses.size() >= 16 || allocated.size() >= static_cast<size_t>(maxSessions) * 16)
            return 0;
        for (uint32_t offset = 2; offset < 65535; ++offset)
        {
            const auto address = subnet + offset;
            if (allocated.count(address) == 0)
            {
                if (!store.ReserveAddress(address))
                    return 0;
                allocated.insert(address);
                session.addresses[local] = address;
                destinations[address] = &session;
                if (session.active && session.active->bound)
                    dataSnapshotDirty = true;
                return address;
            }
        }
        return 0;
    }
    void Retire(std::shared_ptr<Socket> &socket)
    {
        if (!socket)
            return;
        socket->enabled.store(false);
        while (socket->inFlight.load())
            std::this_thread::yield();
        quarantine.push_back({socket, Clock::now() + std::chrono::minutes(2)});
        socket.reset();
    }
    bool RestoreRetiredPort(uint16_t port)
    {
        const auto until = Clock::now() + std::chrono::minutes(2);
        const int fd = BindPort(port, 256 * 1024, listenAddress);
        if (fd < 0)
        {
            if (errno != EADDRINUSE)
                return false;
            occupiedRetiredPorts.emplace(port, until);
            return true;
        }
        if (!Drop(port, true))
        {
            close(fd);
            return false;
        }
        auto socket = std::make_shared<Socket>();
        socket->fd = fd;
        socket->port = port;
        const bool cleaned = Allow(port, false);
        if (!cleaned)
            logger.logLazy(LOGGER_LEVEL_WARNING, [&] {
                return "retired_port_cleanup_deferred port=" + std::to_string(port);
            });
        quarantine.push_back({socket, until, cleaned});
        return true;
    }
    void Close(Session &session)
    {
        if (session.diagnosticIdentity) diagnostics.Revoke(session.diagnosticIdentity);
        if (session.active && session.active->bound)
            dataSnapshotDirty = true;
        Retire(session.active);
        Retire(session.pending);
        for (const auto &address : session.addresses)
        {
            destinations.erase(address.second);
            retiredAddresses.push_back(
                {address.second, Clock::now() + std::chrono::minutes(2), false});
        }
        session.addresses.clear();
    }
    std::shared_ptr<Socket> Reserve()
    {
        size_t pending = 0, sockets = quarantine.size() + occupiedRetiredPorts.size();
        for (const auto &session : sessions)
        {
            if (session.second->pending)
            {
                ++pending;
                ++sockets;
            }
            if (session.second->active)
                ++sockets;
        }
        if (sockets >= 1024)
            return {};
        if (pending >= static_cast<size_t>(maxSessions) * 2)
            return {};
        uint32_t random = 0;
        Random(reinterpret_cast<uint8_t *>(&random), sizeof(random));
        for (uint32_t attempt = 0; attempt < 64512; ++attempt)
        {
            const uint16_t port = static_cast<uint16_t>(1024 + (random + attempt) % 64512);
            if ((port >= portStart && port <= portEnd) ||
                (controlChange && IncludesPort(controlChange->range, port)))
                continue;
            const int fd = bindSessionPort(port, 8 * 1024 * 1024, listenAddress);
            if (fd < 0) {
                const int error = errno;
                if (error == EADDRINUSE) continue;
                logger.logLazy(LOGGER_LEVEL_WARNING, [&] {
                    return "session_socket_failed target_receive_bytes=8388608 errno=" + std::to_string(error);
                });
                return {};
            }
            const auto reserved = store.ReservePort(port);
            if (reserved != PortReservation::Reserved)
            {
                close(fd);
                if (reserved == PortReservation::Occupied)
                    continue;
                if (reserved == PortReservation::Unavailable)
                    logger.log(LOGGER_LEVEL_WARNING, "session_port_storage_unavailable");
                return {};
            }
            const bool accepted = !firewall || Allow(port, true);
            if (!accepted || (firewall && !Drop(port, false)))
            {
                if (!Allow(port, false) || !store.ReleasePort(port))
                {
                    auto socket = std::make_shared<Socket>();
                    socket->fd = fd;
                    socket->port = port;
                    quarantine.push_back({socket, Clock::now() + std::chrono::minutes(2)});
                    logger.logLazy(LOGGER_LEVEL_WARNING, [&] {
                        return "reserve_firewall_failed port=" + std::to_string(port) +
                               (accepted ? " stage=drop" : " stage=accept") + " deferred=quarantine";
                    });
                    return {};
                }
                close(fd);
                logger.logLazy(LOGGER_LEVEL_WARNING, [&] {
                    return "reserve_firewall_failed port=" + std::to_string(port) +
                           (accepted ? " stage=drop" : " stage=accept");
                });
                return {};
            }
            auto socket = std::make_shared<Socket>();
            socket->fd = fd;
            socket->port = port;
            Random(socket->challenge.data(), socket->challenge.size());
            return socket;
        }
        return {};
    }
    bool Initialize(const std::string &path);
    std::string ControlHistoryPath() const { return directory + "/control-ports-online.json"; }
    bool RecoverControlChange();
    bool CompleteControlChange(Json &config);
    void MaintainControlChange(Clock::time_point now);
    std::set<uint16_t> ScheduledControls(const ControlRange &range, uint64_t utc, uint64_t serviceTime) const;
    std::set<uint16_t> ControlEntryPorts(const ControlRange &range, uint64_t utc, uint64_t serviceTime) const;
    bool OpenControl(uint16_t port);
    bool SetControlRangeDrop(const ControlRange &range, bool add);
    void PruneControlRangeDrops();
    void CloseUnusedControls(const std::set<uint16_t> &required);
    Json CheckControlRange(const ControlRange &range);
    Json ControlPortCommand(const Json &command, const ClientId *initiator, const Id *operationId,
                            const std::shared_ptr<Socket> &socket);
    bool HandleControlEntry(int fd, const sockaddr_in &peer, const uint8_t *data, size_t size);
    void Maintain();
    void Control(int fd, const sockaddr_in &peer, const uint8_t *data, size_t length);
    bool StartServiceClock(const std::string &boot);
    uint64_t ServiceTime();
    uint16_t AdmissionPort(int fd) const;
    size_t BusyReplyLimit() const;
    void Bootstrap(int fd, const sockaddr_in &peer, const Message &message);
    void HelloRequest(int fd, const sockaddr_in &peer, const Message &message);
    void SendBusy(int fd, const sockaddr_in &peer, const ClientRecord &client, const Message &request,
                  const Bytes &fingerprint, uint16_t bootstrapPort, BusyReason reason, Clock::time_point until);
    bool TrySessionControl(int fd, const sockaddr_in &peer, const Bytes &outer, Socket *binding = nullptr);
    void Data(Session &session, Socket &socket, const sockaddr_in &peer, const uint8_t *data, size_t length);
    void ExpireProbes(Clock::time_point now);
    Json PrepareProbe(const ClientId *initiator = nullptr, const std::shared_ptr<Socket> &socket = {});
    bool HandleProbe(int fd, const sockaddr_in &peer, const uint8_t *data, size_t size);
    using AdminCacheLookup = std::function<std::optional<Json>()>;
    Json AdminCommand(const Json &command, uid_t peerUid);
    Json SessionAdminCommand(const Session &session, const Socket &socket, const Json &command,
                             const AdminCacheLookup &lookup = {}, size_t maximumPayload = MaxAdminPayload,
                             const Id *operationId = nullptr);
    Json ExecuteAdminCommand(const Json &command, const ClientId *initiator, const Id &operationId,
                             size_t maximumPayload, const std::shared_ptr<Socket> &socket = {});
    Json DispatchAdminCommand(const Json &command, const ClientId *initiator, const AdminCacheLookup &lookup,
                              size_t maximumPayload = MaxAdminPayload, const std::shared_ptr<Socket> &socket = {});
    Json SettingsCommand(const Json &command, const std::string &operation);
    Json ServerCommand(const std::string &operation);
    Json SessionsCommand(const Json &command, const std::string &operation, const ClientId *initiator,
                         size_t maximumPayload);
    bool ApplyDns(const std::string &dns);
    void ReconcileDns();
    void ExpireAdminResults(Clock::time_point now);
    bool ActiveAdminSocket(const Socket &socket) const;
    bool SubmitAdmin(std::function<void()> work);
    bool StartAdminWorker();
    void StopAdminWorker();
    void AdminWorkerLoop();
    void WakeControlOwner();
    void RunControlWork();
    void ReplyLocalAdmin(int connection, const Json &result);
    void ReplySessionAdmin(Socket &socket, AdminRecord record, const Json &result, size_t replyBudget);
    ClientStore &AdminDatabase() { return adminStore ? *adminStore : store; }

    template<typename Action> auto OnControlOwner(Action action)
    {
        if (!adminStore)
            return action();
        auto task = std::make_shared<std::packaged_task<decltype(action())()>>(std::move(action));
        auto result = task->get_future();
        {
            std::lock_guard lock(adminWorkMutex);
            controlWork = [task] { (*task)(); };
        }
        WakeControlOwner();
        return result.get();
    }
    void PollAdmin(bool acceptReady);
    void QueueSessionAdmin(const std::shared_ptr<Socket> &socket, const Bytes &plaintext);
    void PollSessionAdmin(Clock::time_point now = Clock::now());
    void Run(const std::atomic<bool> &running);
    void Publish();
    void DataLoop();
    bool SendDataToClient(Socket &socket, const Bytes &bytes)
    {
        if (Send(socket.fd, socket.peer, bytes))
            return true;
        lastUdpSendError.store(errno, std::memory_order_relaxed);
        udpSendErrors.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    bool WriteTun(const uint8_t *packet, size_t length)
    {
        const auto written = write(tun, packet, length);
        if (written == static_cast<ssize_t>(length))
            return true;
        lastTunWriteError.store(written < 0 ? errno : EIO, std::memory_order_relaxed);
        tunWriteErrors.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
};

V2Server::V2Server() : impl_(std::make_unique<Impl>())
{
}
V2Server::~V2Server() = default;
bool V2Server::Initialize(const std::string &path)
{
    if (PortRecoveryPending(ParentDirectory(path)))
    {
        std::cerr << "control_port_recovery_required" << std::endl;
        return false;
    }
    return impl_->Initialize(path);
}
void V2Server::Run(const std::atomic<bool> &running)
{
    impl_->Run(running);
}

bool V2Server::Impl::Initialize(const std::string &path)
{
    try
    {
        if (!miga::v2::Initialize())
            return false;
        configPath = path;
        std::ifstream input(path);
        if (!input || !(input >> settings) || settings.value("protocol", 0) != 2)
            return false;
        const auto level = settings.value("log_level", std::string("info"));
        logger.enable(LogLevel(level), isatty(STDOUT_FILENO) != 0);
        directory = settings.value("state_directory", std::string("/var/lib/miga"));
        if (!SecureDirectory(directory) || (stateLock = LockStateDirectory(directory, LOCK_EX)) < 0 ||
            AdminEndpointInUse(directory, directory + "/admin.sock") ||
            !LoadIdentity(directory, privateKey, publicKey, shared) || !RecoverControlChange())
            return false;
        controlRevision = settings.value("control_ports_revision", uint64_t{0});
        host = settings.at("host").get<std::string>();
        in_addr listenAddressParsed{};
        if (inet_pton(AF_INET, host.c_str(), &listenAddressParsed) == 1)
            listenAddress = listenAddressParsed.s_addr;
        else
        {
            addrinfo hints{};
            hints.ai_family = AF_INET;
            hints.ai_socktype = SOCK_DGRAM;
            addrinfo *resolved = nullptr;
            if (getaddrinfo(host.c_str(), nullptr, &hints, &resolved) != 0 || resolved == nullptr)
                return false;
            listenAddress = reinterpret_cast<const sockaddr_in *>(resolved->ai_addr)->sin_addr.s_addr;
            freeaddrinfo(resolved);
        }
        interface = settings.at("interface").get<std::string>();
        cidr = settings.at("virtual_subnet").get<std::string>();
        maxSessions = settings.value("max_sessions", 64u);
        const auto ports = settings.value("control_ports", Json::array({10000, 15000}));
        if (!ports.is_array() || ports.size() != 2 || !ports[0].is_number_integer() || !ports[1].is_number_integer())
            return false;
        const auto start = ports[0].get<int64_t>(), end = ports[1].get<int64_t>();
        if (start < 1024 || end > 65535 || start > end || maxSessions == 0 || maxSessions > 512 ||
            maxSessions * 8 > 64512 - (end - start + 1))
            return false;
        portStart = static_cast<uint16_t>(start);
        portEnd = static_cast<uint16_t>(end);
        const auto slash = cidr.find('/');
        in_addr base{};
        if (slash == std::string::npos || cidr.substr(slash) != "/16" ||
            inet_pton(AF_INET, cidr.substr(0, slash).c_str(), &base) != 1)
            return false;
        subnet = ntohl(base.s_addr);
        if ((subnet & 65535) != 0 || !((subnet >> 24) == 10 || (subnet >> 20) == 0xac1 || (subnet >> 16) == 0xc0a8))
            return false;
        if (interface.empty() || interface.size() >= IFNAMSIZ ||
            interface.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-") !=
                std::string::npos)
            return false;
        for (const auto *table : {"/proc/net/udp", "/proc/net/udp6"})
        {
            std::ifstream sockets(table);
            std::string line;
            if (!sockets || !std::getline(sockets, line))
                return false;
            while (std::getline(sockets, line))
            {
                std::istringstream fields(line);
                std::string index, local;
                if (!(fields >> index >> local))
                    return false;
                const auto colon = local.find_last_of(':');
                if (colon == std::string::npos)
                    return false;
                const auto port = std::stoul(local.substr(colon + 1), nullptr, 16);
                if (port >= portStart && port <= portEnd)
                    return false;
            }
        }
        std::string routes;
        if (!Capture({"ip", "-j", "-4", "route", "show", "table", "all"}, routes))
            return false;
        for (const auto &route : Json::parse(routes))
        {
            const auto destination = route.value("dst", std::string("default"));
            if (destination == "default" || route.value("dev", std::string()) == "tun_miga")
                continue;
            const auto delimiter = destination.find('/');
            in_addr address{};
            if (inet_pton(AF_INET, destination.substr(0, delimiter).c_str(), &address) != 1)
                return false;
            const unsigned bits = delimiter == std::string::npos
                                      ? 32
                                      : static_cast<unsigned>(std::stoul(destination.substr(delimiter + 1)));
            if (bits > 32)
                return false;
            const uint32_t mask = bits == 0 ? 0 : 0xffffffffu << (32 - bits);
            const auto low = ntohl(address.s_addr) & mask;
            const auto high = low | ~mask;
            if (low <= subnet + 65535 && high >= subnet)
                return false;
        }
        if (!store.Open(directory + "/clients.sqlite3"))
            return false;
        std::ifstream bootFile("/proc/sys/kernel/random/boot_id");
        std::string boot;
        if (!(bootFile >> boot) || !StartServiceClock(boot))
            return false;
        envelope = EnvelopeKey(shared);
        schedule = ScheduleKey(shared);
        tun = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (tun < 0)
            return false;
        ifreq request{};
        request.ifr_flags = IFF_TUN | IFF_NO_PI;
        std::strcpy(request.ifr_name, "tun_miga");
        if (ioctl(tun, TUNSETIFF, &request) != 0 ||
            !RunCommand({"ip", "addr", "replace", TextIp(subnet + 1) + "/16", "dev", "tun_miga"}) ||
            !RunCommand({"ip", "link", "set", "dev", "tun_miga", "mtu", "65535", "up"}) || !SetupFirewall())
            return false;
        std::vector<uint32_t> oldAddresses;
        std::vector<uint16_t> oldPorts;
        if (!store.ReservedAddresses(oldAddresses) || !store.ReservedPorts(oldPorts) || oldPorts.size() > 1024)
            return false;
        for (const auto address : oldAddresses)
        {
            if (address <= subnet + 1 || address >= subnet + 65535)
                return false;
            allocated.insert(address);
            retiredAddresses.push_back({address, Clock::now() + std::chrono::minutes(2), false});
        }
        for (const auto port : oldPorts)
        {
            if (port < 1024 || (port >= portStart && port <= portEnd) || !RestoreRetiredPort(port))
                return false;
        }
        if (!interfaceIp.Start(interface) || !diagnostics.Configure(settings.value("diagnostics", Json())))
            return false;
        diagnostics.SetNetworkSource([this](uint32_t identity) -> std::shared_ptr<const int> {
            const auto snapshot = std::atomic_load(&dataSnapshot);
            for (const auto &socket : snapshot->sockets)
                if (socket->diagnosticIdentity == identity && socket->enabled.load())
                    return std::shared_ptr<const int>(socket, &socket->fd);
            return {};
        }, [this] { return interfaceIp.Get(); });
        diagnostics.load.firewall = [this](uint16_t port, bool add) {
            return RunCommand({"iptables", "-w", add ? "-I" : "-D", "MIGA_V2_UDP", "-i", "tun_miga",
                "-p", "udp", "--dport", std::to_string(port), "-j", "ACCEPT"});
        };
        if (!diagnostics.Start())
            return false;
        adminPath = directory + "/admin.sock";
        admin = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        sockaddr_un local{};
        local.sun_family = AF_UNIX;
        if (admin < 0 || adminPath.size() >= sizeof(local.sun_path))
            return false;
        std::strcpy(local.sun_path, adminPath.c_str());
        struct stat existing{};
        if (lstat(adminPath.c_str(), &existing) == 0)
        {
            if (!S_ISSOCK(existing.st_mode) || existing.st_uid != geteuid())
                return false;
            const int probe = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
            const bool inUse = probe >= 0 && connect(probe, reinterpret_cast<sockaddr *>(&local), sizeof(local)) == 0;
            if (probe >= 0)
                close(probe);
            if (inUse || unlink(adminPath.c_str()) != 0)
                return false;
        }
        const auto oldMask = umask(0077);
        adminBound = bind(admin, reinterpret_cast<sockaddr *>(&local), sizeof(local)) == 0;
        umask(oldMask);
        if (!adminBound || chmod(adminPath.c_str(), 0600) != 0 || listen(admin, 8) != 0)
            return false;
        Maintain();
        if (uint32_t(portStart) + 2 <= portEnd) {
            const auto serviceTime = ServiceTime();
            return serviceTime && controls.count(portStart) &&
                   controls.count(DailyChallengePort(schedule, serviceTime / ServicePeriodSeconds, portStart, portEnd));
        }
        return std::any_of(controls.begin(), controls.end(), [this](const auto &entry) {
            return entry.first != portStart || pingPortCarriesControl;
        });
    }
    catch (...)
    {
        return false;
    }
}

bool V2Server::Impl::StartServiceClock(const std::string &boot)
{
    std::string savedBoot;
    int64_t base = 0, anchor = 0;
    const auto now = serviceTicks();
    if (boot.size() != 36 || now < 0 || !store.LoadServiceClock(savedBoot, base, anchor))
        return false;
    if (boot != savedBoot) {
        if (base > std::numeric_limits<int64_t>::max() - ServicePeriodSeconds) return false;
        base = (base / ServicePeriodSeconds + 1) * ServicePeriodSeconds;
        anchor = now;
        if (!store.SaveServiceClock(boot, base, anchor)) return false;
    }
    if (now < anchor) return false;
    serviceBoot = boot;
    serviceBase = base;
    serviceTick = anchor;
    return ServiceTime() != 0;
}

uint64_t V2Server::Impl::ServiceTime()
{
    if (serviceBoot.empty()) return 0;
    const auto now = serviceTicks();
    if (now < serviceTick || now - serviceTick > std::numeric_limits<int64_t>::max() - serviceBase)
        return 0;
    const auto seconds = serviceBase + (now - serviceTick);
    if (seconds / ServicePeriodSeconds != serviceBase / ServicePeriodSeconds) {
        if (!store.SaveServiceClock(serviceBoot, seconds, now)) return 0;
        serviceBase = seconds;
        serviceTick = now;
    }
    return static_cast<uint64_t>(seconds);
}

bool V2Server::Impl::RecoverControlChange()
{
    const auto path = ControlHistoryPath();
    struct stat info{};
    if (lstat(path.c_str(), &info) != 0)
        return errno == ENOENT;
    Bytes bytes;
    if (info.st_size <= 0 || info.st_size > 65536 || !SecureRead(path, bytes, static_cast<size_t>(info.st_size)))
        return false;
    controlHistory = Json::parse(bytes);
    if (!controlHistory.is_array() || controlHistory.empty() || controlHistory.size() > ControlChangeHistory)
        return false;
    const auto phase = controlHistory.back().at("state").get<std::string>();
    if (phase == "confirmed")
        return CompleteControlChange(settings);
    if (phase != "pending")
        return phase == "committed" || phase == "rolled_back";
    controlHistory.back()["state"] = "rolled_back";
    return SaveControlState(path, controlHistory);
}

bool V2Server::Impl::CompleteControlChange(Json &config)
{
    const auto &change = controlHistory.back();
    const auto previousRevision = change.at("revision").get<uint64_t>();
    const auto revision = config.value("control_ports_revision", uint64_t{0});
    const auto current = config.value("control_ports", Json::array({10000, 15000}));
    const auto &package = change.at("package");
    if (revision == previousRevision && current == package.at("old_ports"))
    {
        auto next = config;
        next["control_ports"] = package.at("new_ports");
        next["control_ports_revision"] = previousRevision + 1;
        if (!SaveControlState(configPath, next))
            return false;
        config = std::move(next);
    }
    else if (revision != previousRevision + 1 || current != package.at("new_ports"))
        return false;
    else if (!SaveControlState(configPath, config))
        return false;
    auto finished = controlHistory;
    finished.back()["state"] = "committed";
    if (!SaveControlState(ControlHistoryPath(), finished))
        return false;
    controlHistory = std::move(finished);
    return true;
}

std::set<uint16_t> V2Server::Impl::ScheduledControls(const ControlRange &range, uint64_t utc,
                                                    uint64_t serviceTime) const
{
    const uint64_t day = utc / 86400;
    std::set<uint16_t> required;
    const auto addDay = [&](uint64_t utcDay) {
        required.insert(DailyPort(schedule, utcDay, range[0], range[1]));
        if (const auto port = DailyChallengePort(schedule, utcDay, range[0], range[1]))
            required.insert(port);
    };
    addDay(day);
    if (utc % 86400 < 300 && day > 0)
        addDay(day - 1);
    if (utc % 86400 >= 86100)
        addDay(day + 1);
    if (serviceTime) {
        const auto servicePeriod = serviceTime / ServicePeriodSeconds;
        const auto addServicePeriod = [&](uint64_t period) {
            if (const auto port = DailyChallengePort(schedule, period, range[0], range[1]))
                required.insert(port);
        };
        addServicePeriod(servicePeriod);
        if (servicePeriod > 0 && serviceTime % ServicePeriodSeconds < 300)
            addServicePeriod(servicePeriod - 1);
        if (serviceTime % ServicePeriodSeconds >= ServicePeriodSeconds - 300)
            addServicePeriod(servicePeriod + 1);
    }
    return required;
}

bool V2Server::Impl::OpenControl(uint16_t port)
{
    if (controls.count(port))
        return true;
    const int fd = BindPort(port, 256 * 1024, listenAddress);
    if (fd < 0)
        return false;
    if (firewall && !Allow(port, true))
    {
        close(fd);
        return false;
    }
    controls.emplace(port, fd);
    return true;
}

bool V2Server::Impl::SetControlRangeDrop(const ControlRange &range, bool add)
{
    const auto ports = std::to_string(range[0]) + ":" + std::to_string(range[1]);
    if (add)
    {
        if (!RunCommand({"iptables", "-w", "-A", "MIGA_V2_UDP", "-p", "udp", "--dport", ports, "-j", "DROP"}))
            return false;
        controlFirewallRanges.insert(range);
        return true;
    }
    if (!RunCommand({"iptables", "-w", "-D", "MIGA_V2_UDP", "-p", "udp", "--dport", ports, "-j", "DROP"}))
        return false;
    controlFirewallRanges.erase(range);
    return true;
}

void V2Server::Impl::PruneControlRangeDrops()
{
    const ControlRange current{portStart, portEnd};
    for (auto it = controlFirewallRanges.begin(); it != controlFirewallRanges.end();)
    {
        const auto range = *it++;
        if (range != current && (!controlChange || range != controlChange->range) &&
            !SetControlRangeDrop(range, false))
            logger.log(LOGGER_LEVEL_WARNING, "control_port_range_cleanup_pending");
    }
}

void V2Server::Impl::CloseUnusedControls(const std::set<uint16_t> &required)
{
    for (auto it = controls.begin(); it != controls.end();)
    {
        if (required.count(it->first) == 0)
        {
            if (firewall && !Allow(it->first, false))
            {
                logger.log(LOGGER_LEVEL_WARNING, "control_port_cleanup_pending");
                ++it;
                continue;
            }
            close(it->second);
            it = controls.erase(it);
        }
        else
            ++it;
    }
}

Json V2Server::Impl::CheckControlRange(const ControlRange &range)
{
    const auto start = std::min(portStart, range[0]), end = std::max(portEnd, range[1]);
    const auto gap = std::max(0, int(std::max(portStart, range[0])) - int(std::min(portEnd, range[1])) - 1);
    const auto available = 64512 - (int(end) - int(start) + 1 - gap);
    const ControlRange current{portStart, portEnd};
    std::set<uint16_t> unavailable;
    std::map<uint16_t, ino_t> own;
    for (const auto &[port, fd] : controls)
    {
        struct stat info{};
        if (fstat(fd, &info) != 0)
            return Json{{"error", "control_ports_check_failed"}};
        own.emplace(port, info.st_ino);
    }
    std::vector<uint16_t> reserved;
    if (!store.ReservedPorts(reserved))
        return Json{{"error", "database_unavailable"}};
    for (const auto port : reserved)
    {
        if (IncludesPort(range, port))
            return Json{{"error", "control_port_occupied"}, {"port", port}};
        if (!IncludesPort(current, port))
            unavailable.insert(port);
    }
    for (const auto *table : {"/proc/net/udp", "/proc/net/udp6"})
    {
        std::ifstream sockets(table);
        std::string line;
        if (!std::getline(sockets, line))
            return Json{{"error", "control_ports_check_failed"}};
        while (std::getline(sockets, line))
        {
            std::istringstream fields(line);
            std::string index, local, ignored;
            ino_t inode = 0;
            if (!(fields >> index >> local))
                return Json{{"error", "control_ports_check_failed"}};
            for (int i = 0; i < 7; ++i)
                fields >> ignored;
            const auto colon = local.find_last_of(':');
            if (colon == std::string::npos || !(fields >> inode))
                return Json{{"error", "control_ports_check_failed"}};
            if (local.size() != colon + 5 ||
                local.find_first_not_of("0123456789abcdefABCDEF", colon + 1) != std::string::npos)
                return Json{{"error", "control_ports_check_failed"}};
            const auto port = static_cast<uint16_t>(std::stoul(local.substr(colon + 1), nullptr, 16));
            const auto control = own.find(port);
            if (IncludesPort(range, port) && (control == own.end() || control->second != inode))
                return Json{{"error", "control_port_occupied"}, {"port", port}};
            if (port >= 1024 && !IncludesPort(range, port) && !IncludesPort(current, port))
                unavailable.insert(port);
        }
        if (!sockets.eof())
            return Json{{"error", "control_ports_check_failed"}};
    }
    const auto free = available - static_cast<int>(unavailable.size());
    if (free < static_cast<int>(maxSessions * 8))
        return Json{{"error", "control_ports_session_reserve"}, {"available", free}, {"minimum", maxSessions * 8}};
    return Json{{"available", free}, {"minimum", maxSessions * 8}};
}

Json V2Server::Impl::ControlPortCommand(const Json &command, const ClientId *initiator, const Id *operationId,
                                       const std::shared_ptr<Socket> &socket)
{
    if (!ValidSessionAdminRequest(command))
        return Json{{"error", "invalid_request"}};
    if (!adminBound)
        return Json{{"error", "server_not_running"}};
    const auto operation = command.at("operation").get<std::string>();
    const auto owner = initiator ? AdminOperationKey(*initiator) : std::string();
    const ControlRange current{portStart, portEnd};
    const auto last = controlHistory.empty() ? controlHistory.end() : std::prev(controlHistory.end());
    const auto currentPackage = [&](const Json &item) {
        return item.at("state") == "committed" && item.at("revision").get<uint64_t>() + 1 == controlRevision &&
               item.at("package").at("new_ports") == Json(current);
    };
    if (operation == "get")
    {
        Json result{{"control_ports", current}, {"revision", controlRevision}};
        if (controlChange)
        {
            result["pending_ports"] = controlChange->range;
            if (last->at("owner") == owner)
                result["pending_id"] = last->at("id");
        }
        for (auto it = controlHistory.rbegin(); it != controlHistory.rend(); ++it)
            if ((!initiator || it->at("owner") == owner) && currentPackage(*it))
            {
                result["package_id"] = it->at("id");
                break;
            }
        return result;
    }
    if (operation == "check")
    {
        const auto range = ReadControlRange(Json::array({command["first_port"], command["last_port"]})).value();
        if (range != current && range[1] - range[0] < 2)
            return Json{{"error", "control_ports_too_narrow"}};
        auto result = CheckControlRange(range);
        if (!result.contains("error"))
            result["revision"] = controlRevision;
        return result;
    }
    const bool begin = operation == "begin";
    if (begin && !operationId)
        return Json{{"error", "invalid_request"}};
    const auto id = begin ? AdminOperationKey(*operationId) : command.at("id").get<std::string>();
    if (operation == "package" && !initiator)
        for (auto it = controlHistory.rbegin(); it != controlHistory.rend(); ++it)
            if (it->at("id") == id && currentPackage(*it))
                return it->at("package");
    const auto record = std::find_if(controlHistory.begin(), controlHistory.end(),
                                     [&](const Json &item) { return item.at("id") == id && item.at("owner") == owner; });
    if (record != controlHistory.end())
    {
        if (begin && record->at("command") != command)
            return Json{{"error", "request_conflict"}};
        if (operation == "package")
            return record->at("state") == "committed" ? record->at("package")
                                                     : Json{{"error", "control_ports_update_unavailable"}};
        Json result{{"id", id}, {"state", record->at("state")}};
        if (begin && record == last && controlChange && !controlChange->acknowledged &&
            record->at("state") == "pending" && controlChange->expires > Clock::now() &&
            (!initiator || (socket && controlChange->socket.lock() == socket && ActiveAdminSocket(*socket))))
            result["ticket"] = controlChange->EntryTicket();
        return result;
    }
    if (!begin)
        return Json{{"error", "control_ports_operation_not_found"}};
    if (controlChange)
        return Json{{"error", "control_ports_busy"}};
    if (controlFirewallRanges.size() > 1)
        return Json{{"error", "control_ports_busy"}};
    if (command.at("revision").get<uint64_t>() != controlRevision ||
        controlRevision >= static_cast<uint64_t>(std::numeric_limits<int64_t>::max()))
        return Json{{"error", "revision_conflict"}};
    if (initiator && (!socket || !ActiveAdminSocket(*socket)))
        return Json{{"error", "session_changed"}};
    const auto range = ReadControlRange(Json::array({command["first_port"], command["last_port"]})).value();
    if (range[1] - range[0] < 2)
        return Json{{"error", "control_ports_too_narrow"}};
    if (range == current)
        return Json{{"error", "control_ports_unchanged"}};

    auto pending = std::make_unique<ControlChange>();
    pending->updateLock = open(settingsUpdateLockPath, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (pending->updateLock < 0 || flock(pending->updateLock, LOCK_EX | LOCK_NB) != 0)
        return Json{{"error", "settings_update_busy"}};
    if (PortRecoveryPending(ParentDirectory(configPath)))
        return Json{{"error", "control_port_recovery_required"}};
    {
        Json config;
        std::ifstream input(configPath);
        if (!input || !(input >> config) || config.value("protocol", 0) != 2)
            return Json{{"error", "config_read_failed"}};
        if (config.value("control_ports_revision", uint64_t{0}) != controlRevision ||
            config.value("control_ports", Json::array({10000, 15000})) != Json(current))
            return Json{{"error", "revision_conflict"}};
    }
    const auto available = CheckControlRange(range);
    if (available.contains("error"))
        return available;
    const auto serviceTime = ServiceTime();
    if (!serviceTime)
        return Json{{"error", "control_ports_entry_unavailable"}};
    pending->range = range;
    pending->socket = socket;
    Random(pending->ticket.data(), pending->ticket.size());
    Random(pending->key.data(), pending->key.size());
    const auto utc = static_cast<uint64_t>(std::time(nullptr));
    for (const auto port : ControlEntryPorts(range, utc, serviceTime))
        pending->proofs.try_emplace(port);
    auto required = ScheduledControls(range, utc, serviceTime);
    required.insert(range[0]);
    if (firewall && !SetControlRangeDrop(range, true))
        return Json{{"error", "control_port_unavailable"}};
    std::set<uint16_t> previous;
    for (const auto &entry : controls)
        previous.insert(entry.first);
    for (const auto port : required)
        if (!OpenControl(port))
        {
            CloseUnusedControls(previous);
            PruneControlRangeDrops();
            return Json{{"error", "control_port_unavailable"}, {"port", port}};
        }
    auto history = controlHistory;
    if (history.size() >= ControlChangeHistory)
    {
        const auto discarded = std::find_if(history.begin(), history.end(),
                                            [](const Json &item) { return item.at("state") == "rolled_back"; });
        history.erase(discarded != history.end() ? discarded : history.begin());
    }
    history.push_back({{"id", id}, {"owner", owner}, {"state", "pending"},
                       {"revision", controlRevision}, {"command", command}});
    if (!SaveControlState(ControlHistoryPath(), history))
    {
        CloseUnusedControls(previous);
        PruneControlRangeDrops();
        return Json{{"error", "config_write_failed"}};
    }
    controlHistory = std::move(history);
    pending->expires = Clock::now() + ControlChangeLifetime;
    controlChange = std::move(pending);
    return Json{{"id", id}, {"state", "pending"}, {"ticket", controlChange->EntryTicket()}};
}

std::set<uint16_t> V2Server::Impl::ControlEntryPorts(const ControlRange &range, uint64_t utc, uint64_t serviceTime) const
{
    std::set<uint16_t> ports{DailyPort(schedule, utc / 86400, range[0], range[1]),
                             DailyChallengePort(schedule, serviceTime / ServicePeriodSeconds, range[0], range[1])};
    ports.erase(range[0]);
    return ports;
}

bool V2Server::Impl::HandleControlEntry(int fd, const sockaddr_in &peer, const uint8_t *data, size_t size)
{
    if (!controlChange || size != ProbeMinSize ||
        sodium_memcmp(controlChange->ticket.data(), data, Id{}.size()) != 0)
        return false;
    auto &change = *controlChange;
    const auto loopback = [](uint32_t ip) { return ntohl(ip) >> 24 == 127; };
    if (change.acknowledged || change.expires <= Clock::now() ||
        (loopback(peer.sin_addr.s_addr) && !loopback(listenAddress)))
        return true;
    const auto listener = AdmissionPort(fd);
    const auto bodySize = size - ProbeTagSize;
    if (listener == change.range[0])
    {
        const auto hello = ProbeTag(change.key, ControlEntryHello, data, bodySize);
        if (sodium_memcmp(hello.data(), data + bodySize, hello.size()) != 0)
            return true;
        if (!change.response.empty() && !SamePeer(change.peer, peer))
            return true;
        if (change.response.empty() || change.hello != hello)
        {
            change.peer = peer;
            change.hello = hello;
            change.response.resize(size);
            Random(change.response.data(), bodySize);
            change.ready = ProbeTag(change.key, ControlEntryReady, change.response.data(), bodySize, &hello);
            std::copy(change.ready.begin(), change.ready.end(), change.response.begin() + bodySize);
            for (auto &port : change.proofs)
                port.second = {};
        }
        Send(fd, peer, change.response);
        return true;
    }
    const auto scheduled = change.proofs.find(listener);
    if (scheduled == change.proofs.end() || scheduled->second.acknowledged || change.response.empty() ||
        change.peer.sin_addr.s_addr != peer.sin_addr.s_addr)
        return true;
    auto &proof = scheduled->second;
    const auto check = ProbeTag(change.key, ControlEntryCheck, data, bodySize, &change.ready);
    if (sodium_memcmp(check.data(), data + bodySize, check.size()) == 0)
    {
        if (proof.response.empty() || proof.request != check || !SamePeer(proof.peer, peer))
        {
            proof.request = check;
            proof.peer = peer;
            proof.response.resize(size);
            Random(proof.response.data(), bodySize);
            proof.responseTag = ProbeTag(change.key, ControlEntryPath, proof.response.data(), bodySize, &check);
            std::copy(proof.responseTag.begin(), proof.responseTag.end(), proof.response.begin() + bodySize);
        }
        Send(fd, peer, proof.response);
        return true;
    }
    if (proof.response.empty() || !SamePeer(proof.peer, peer))
        return true;
    const auto ack = ProbeTag(change.key, ControlEntryAck, data, bodySize, &proof.responseTag);
    if (sodium_memcmp(ack.data(), data + bodySize, ack.size()) != 0)
        return true;
    const auto owner = controlHistory.back().at("owner").get<std::string>();
    if (!owner.empty())
    {
        ClientId client{};
        const auto session = change.socket.lock();
        if (!session || !ActiveAdminSocket(*session) || !ReadAdminId(owner, client) ||
            !store.ReadActiveAdmin(client).value_or(false))
            return true;
    }
    proof.acknowledged = true;
    change.acknowledged = std::all_of(change.proofs.begin(), change.proofs.end(),
                                      [](const auto &port) { return port.second.acknowledged; });
    if (change.acknowledged)
        nextMaintenance = Clock::now();
    return true;
}

void V2Server::Impl::MaintainControlChange(Clock::time_point now)
{
    if (!controlChange)
        return;
    const auto &change = *controlChange;
    const auto phase = controlHistory.back().at("state").get<std::string>();
    bool candidateUnusable = false;
    if (change.acknowledged && phase != "confirmed")
    {
        const auto serviceTime = ServiceTime();
        const auto required = ControlEntryPorts(change.range, static_cast<uint64_t>(std::time(nullptr)), serviceTime);
        candidateUnusable = !serviceTime || required.size() != change.proofs.size() ||
                            std::any_of(required.begin(), required.end(),
                                        [&](const auto port) { return change.proofs.count(port) == 0; }) ||
                            CheckControlRange(change.range).contains("error");
    }
    if (!change.acknowledged || candidateUnusable)
    {
        if (!candidateUnusable && now < change.expires)
            return;
        auto finished = controlHistory;
        finished.back()["state"] = "rolled_back";
        if (SaveControlState(ControlHistoryPath(), finished))
        {
            controlHistory = std::move(finished);
            controlChange.reset();
        }
        return;
    }
    if (phase != "confirmed")
    {
        const auto key = Base64(publicKey.data(), publicKey.size());
        const auto length = [](uint16_t first, uint16_t last) {
            return std::to_string(first) + ":" + std::to_string(last);
        };
        const auto message = std::string(ControlPortDomain) + host + "\n" + key + "\n" +
                             length(portStart, portEnd) + "\n" + length(change.range[0], change.range[1]);
        ControlPortSignature proof{};
        if (!SignControlPorts(privateKey, message, proof) || !VerifyControlPorts(publicKey, message, proof))
            return;
        auto confirmed = controlHistory;
        confirmed.back()["state"] = "confirmed";
        confirmed.back()["package"] = {{"version", 2}, {"host", host}, {"server_key", key},
                                       {"old_ports", {portStart, portEnd}}, {"new_ports", change.range},
                                       {"proof", Base64(proof.data(), proof.size())}};
        if (!SaveControlState(ControlHistoryPath(), confirmed))
            return;
        controlHistory = std::move(confirmed);
    }
    Json config;
    std::ifstream input(configPath);
    try
    {
        if (!input || !(input >> config) || config.value("protocol", 0) != 2 || !CompleteControlChange(config))
            return;
    }
    catch (const Json::exception &)
    {
        return;
    }
    portStart = change.range[0];
    portEnd = change.range[1];
    ++controlRevision;
    controlChange.reset();
}

void V2Server::Impl::Maintain()
{
    const auto now = Clock::now();
    const auto utc = static_cast<uint64_t>(std::time(nullptr));
    MaintainControlChange(now);
    const auto serviceTime = ServiceTime();
    ordinaryControls = ScheduledControls({portStart, portEnd}, utc, serviceTime);
    pingPortCarriesControl = ordinaryControls.count(portStart) != 0;
    ordinaryControls.insert(portStart);
    auto required = ordinaryControls;
    if (controlChange)
    {
        const auto trial = ScheduledControls(controlChange->range, utc, serviceTime);
        required.insert(trial.begin(), trial.end());
        required.insert(controlChange->range[0]);
        for (const auto &proof : controlChange->proofs)
            required.insert(proof.first);
    }
    for (const auto port : required)
        OpenControl(port);
    CloseUnusedControls(required);
    PruneControlRangeDrops();
    ExpireProbes(Clock::now());
    std::map<Id, bool> revoked;
    for (const auto &session : sessions)
        if (revoked.count(session.second->client) == 0)
        {
            bool value = false;
            if (store.IsRevoked(session.second->client, value))
                revoked[session.second->client] = value;
        }
    for (auto it = sessions.begin(); it != sessions.end();)
    {
        auto &session = *it->second;
        for (auto cached = session.replies.begin(); cached != session.replies.end();)
        {
            if (cached->second.until != Clock::time_point{} && now >= cached->second.until)
                cached = session.replies.erase(cached);
            else
                ++cached;
        }
        if (session.active)
        {
            const auto ticks = session.active->received.load(std::memory_order_relaxed);
            if (ticks)
                session.activity = std::max(session.activity, Clock::time_point(Clock::duration(ticks)));
        }
        if (session.pending && now - session.pending->created >= std::chrono::seconds(30))
            Retire(session.pending);
        if ((!session.active && !session.pending) || now - session.activity >= std::chrono::minutes(5) ||
            (revoked.count(session.client) != 0 && revoked[session.client]))
        {
            Close(session);
            it = sessions.erase(it);
        }
        else
            ++it;
    }
    const auto portLive = [this](uint16_t port) {
        for (const auto &entry : sessions)
            if ((entry.second->active && entry.second->active->port == port) ||
                (entry.second->pending && entry.second->pending->port == port))
                return true;
        return false;
    };
    const auto portDeadline = Clock::now() + std::chrono::milliseconds(25);
    size_t portOperations = 0;
    for (size_t remaining = quarantine.size(); remaining && portOperations < 8 && Clock::now() < portDeadline; --remaining)
    {
        auto entry = std::move(quarantine.front());
        quarantine.pop_front();
        const auto port = entry.socket->port;
        const bool live = portLive(port);
        if (!entry.dropped && live && now >= entry.until)
        {
            continue;
        }
        if (!live && now >= entry.retryAt)
        {
            if (!entry.dropped)
            {
                ++portOperations;
                entry.dropped = Drop(port, true) && Allow(port, false);
                if (!entry.dropped)
                    entry.retryAt = Clock::now() + std::chrono::seconds(5);
            }
            else if (now >= entry.until && entry.socket.use_count() == 1)
            {
                ++portOperations;
                if (Drop(port, false) && store.ReleasePort(port))
                    continue;
                entry.retryAt = Clock::now() + std::chrono::seconds(5);
            }
        }
        quarantine.push_back(std::move(entry));
    }
    for (auto it = occupiedRetiredPorts.begin(); it != occupiedRetiredPorts.end();)
    {
        if (now >= it->second && store.ReleasePort(it->first))
            it = occupiedRetiredPorts.erase(it);
        else
            ++it;
    }
    const auto addressDeadline = Clock::now() + std::chrono::milliseconds(25);
    size_t addressOperations = 0;
    for (size_t remaining = retiredAddresses.size(); remaining && addressOperations < 8 && Clock::now() < addressDeadline; --remaining)
    {
        auto entry = retiredAddresses.front();
        retiredAddresses.pop_front();
        if (now >= entry.retryAt && (!entry.cleaned || now >= entry.until))
        {
            ++addressOperations;
            if (Conntrack(entry.address))
            {
                if (!entry.cleaned)
                {
                    entry.cleaned = true;
                    entry.until = Clock::now() + std::chrono::minutes(2);
                }
                else if (store.ReleaseAddress(entry.address))
                {
                    allocated.erase(entry.address);
                    continue;
                }
            }
            entry.retryAt = Clock::now() + std::chrono::seconds(5);
        }
        retiredAddresses.push_back(entry);
    }
    for (auto it = challenges.begin(); it != challenges.end();)
    {
        if (now >= it->second.until) it = challenges.erase(it);
        else ++it;
    }
    for (auto it = firstReplies.begin(); it != firstReplies.end();)
    {
        if (now >= it->second.until)
            it = firstReplies.erase(it);
        else
            ++it;
    }
    for (auto it = busyReplies.begin(); it != busyReplies.end();)
    {
        if (now >= it->second.until)
            it = busyReplies.erase(it);
        else
            ++it;
    }
    for (auto it = ipBuckets.begin(); it != ipBuckets.end();)
    {
        if (now - it->second.updated > std::chrono::minutes(10))
            it = ipBuckets.erase(it);
        else
            ++it;
    }
    for (auto it = clientBuckets.begin(); it != clientBuckets.end();)
    {
        if (now - it->second.updated > std::chrono::minutes(10))
            it = clientBuckets.erase(it);
        else
            ++it;
    }
    const auto sends = udpSendErrors.exchange(0, std::memory_order_relaxed);
    const auto receives = udpReceiveErrors.exchange(0, std::memory_order_relaxed);
    const auto writes = tunWriteErrors.exchange(0, std::memory_order_relaxed);
    const auto reads = tunReadErrors.exchange(0, std::memory_order_relaxed);
    if (sends || receives || writes || reads)
        logger.logLazy(LOGGER_LEVEL_WARNING, [&] {
            return "runtime_io_error udp_send_errors=" + std::to_string(sends) +
                   " udp_receive_errors=" + std::to_string(receives) + " tun_write_errors=" + std::to_string(writes) +
                   " tun_read_errors=" + std::to_string(reads) +
                   " udp_send_errno=" + std::to_string(lastUdpSendError.load(std::memory_order_relaxed)) +
                   " udp_receive_errno=" + std::to_string(lastUdpReceiveError.load(std::memory_order_relaxed)) +
                   " tun_write_errno=" + std::to_string(lastTunWriteError.load(std::memory_order_relaxed)) +
                   " tun_read_errno=" + std::to_string(lastTunReadError.load(std::memory_order_relaxed));
        });
    if (controlReadyDelayMs >= 100 || maintenanceDurationMs >= 100)
        logger.logLazy(LOGGER_LEVEL_WARNING, [&] {
            return "control_loop_delay ready_to_dispatch_ms=" + std::to_string(controlReadyDelayMs) +
                   " prior_maintenance_ms=" + std::to_string(maintenanceDurationMs);
        });
    controlReadyDelayMs = 0;
    nextMaintenance = now + std::chrono::seconds(1);
    Publish();
}

void V2Server::Impl::Publish()
{
    if (!dataSnapshotDirty)
        return;
    auto snapshot = std::make_shared<DataSnapshot>();
    for (const auto &entry : sessions)
    {
        const auto &session = *entry.second;
        if (!session.active || !session.active->bound)
            continue;
        snapshot->sockets.push_back(session.active);
        for (const auto &address : session.addresses)
            snapshot->routes.emplace(address.second, DataRoute{session.active, session.active->peer.sin_addr.s_addr});
    }
    std::atomic_store(&dataSnapshot, std::shared_ptr<const DataSnapshot>(snapshot));
    dataSnapshotDirty = false;
}

uint16_t V2Server::Impl::AdmissionPort(int fd) const
{
    const auto listener = std::find_if(controls.begin(), controls.end(), [fd](const auto &entry) { return entry.second == fd; });
    return listener == controls.end() ? 0 : listener->first;
}

size_t V2Server::Impl::BusyReplyLimit() const
{
    return (std::min)(size_t{4096}, (std::max)(size_t{64}, size_t(maxSessions) * 64));
}

void V2Server::Impl::Bootstrap(int fd, const sockaddr_in &peer, const Message &message)
{
    const auto now = Clock::now();
    const uint16_t listener = AdmissionPort(fd);
    const bool service = message.operation == Operation::ServiceBootstrap;
    if (message.version != ControlVersion::V21 || !listener || (service && listener != portStart) ||
        message.body.size() != Id{}.size() + sizeof(ChallengeCapability) + Key{}.size() ||
        Get16(message.body.data() + Id{}.size()) != ChallengeCapability || !bootstrapBucket.Take(100, 100, now))
        return;
    Id id{};
    std::copy_n(message.body.begin(), id.size(), id.begin());
    ClientRecord client;
    if (!store.Get(id, client) || client.revoked) return;
    const auto proof = BootstrapProof(client.secret, message.operation, publicKey, id, message.request, {});
    if (!VerifyBootstrapProof(proof, message.body.data() + id.size() + sizeof(ChallengeCapability))) return;
    auto found = challenges.find({id, message.request});
    if (found == challenges.end())
    {
        if (challenges.size() >= 4 * maxSessions || (clientBuckets.count(id) == 0 && clientBuckets.size() >= 65536) ||
            !clientBuckets[id].Take(1, 4, now)) return;
        const auto serviceTime = service ? ServiceTime() : uint64_t{0};
        if (service && !serviceTime) return;
        const auto port = service ? DailyChallengePort(schedule, serviceTime / ServicePeriodSeconds, portStart, portEnd) : listener;
        if (!port || !controls.count(port)) return;
        Challenge challenge{{}, peer, now + std::chrono::seconds(45), port, serviceTime};
        Random(challenge.token.data(), challenge.token.size());
        found = challenges.emplace(std::make_pair(id, message.request), challenge).first;
    }
    const auto &issued = found->second;
    if (service != (issued.serviceTime != 0) || (!service && issued.port != listener) ||
        !controls.count(issued.port) || !SamePeer(issued.peer, peer) || issued.until <= now) return;
    Message response{service ? Operation::ServiceBootstrapReply : Operation::BootstrapReply, message.request,
                     Bytes(issued.token.begin(), issued.token.end()), message.version};
    Put64(response.body, service ? issued.serviceTime : static_cast<uint64_t>(std::time(nullptr)));
    const auto mac = BootstrapProof(client.secret, response.operation, publicKey, id, message.request, response.body);
    Put16(response.body, ChallengeCapability);
    response.body.insert(response.body.end(), mac.begin(), mac.end());
    Send(fd, peer, Seal(envelope, EncodeMessage(response), 384, 384));
}

void V2Server::Impl::HelloRequest(int fd, const sockaddr_in &peer, const Message &message)
{
    Hello hello;
    const bool fresh = message.operation == Operation::FreshHello;
    if (fresh != (message.version == ControlVersion::V21)) return;
    const uint16_t bootstrapPort = fresh ? AdmissionPort(fd) : 0;
    if (fresh && (!bootstrapPort || message.body.size() < 32)) return;
    if (!DecodeHello(fresh ? Bytes(message.body.begin() + 32, message.body.end()) : message.body, hello))
        return;
    const auto now = Clock::now();
    ClientRecord client;
    if (!store.Get(hello.client, client) || client.revoked)
        return;
    const auto utc = static_cast<int64_t>(std::time(nullptr));
    if (fresh)
    {
        Bytes transcript;
        transcript.reserve(32 + hello.noise.size());
        transcript.insert(transcript.end(), message.body.begin(), message.body.begin() + 32);
        transcript.insert(transcript.end(), hello.noise.begin(), hello.noise.end());
        auto proof = BootstrapProof(client.secret, message.operation, publicKey, hello.client, message.request, transcript);
        if (hello.time != 0 || !Equal(proof, hello.proof)) return;
    }
    else
    {
        const auto proof = HelloProof(client.secret, hello.client, hello.time, message.request, publicKey, hello.noise);
        if (!Equal(proof, hello.proof) || hello.time > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) ||
            static_cast<int64_t>(hello.time) < utc - 120 || static_cast<int64_t>(hello.time) > utc + 120)
            return;
    }
    const auto fingerprint = HelloFingerprint(envelope, message.body);
    const auto known = firstReplies.find({hello.client, message.request});
    if (known != firstReplies.end())
    {
        if (known->second.bootstrapPort == bootstrapPort && SamePeer(known->second.peer, peer) &&
            known->second.fingerprint == fingerprint)
            Send(fd, peer, known->second.response);
        return;
    }
    const auto limitReached = [&](BusyReason &reason) {
        size_t count = 0, occupied = 0;
        for (const auto &session : sessions)
            if (session.second->active || session.second->pending)
            {
                ++occupied;
                if (session.second->client == hello.client)
                    ++count;
            }
        if (client.maxConnections && count >= client.maxConnections)
        {
            reason = BusyReason::InvitationLimit;
            return true;
        }
        if (occupied >= maxSessions)
        {
            reason = BusyReason::ServerLimit;
            return true;
        }
        return false;
    };
    auto refused = busyReplies.find({hello.client, message.request});
    if (refused != busyReplies.end() && refused->second.until <= now)
    {
        busyReplies.erase(refused);
        refused = busyReplies.end();
    }
    bool validatedFreshRetry = false;
    auto refusalUntil = now + std::chrono::minutes(10);
    if (refused != busyReplies.end())
    {
        if (refused->second.bootstrapPort != bootstrapPort || !SamePeer(refused->second.peer, peer) ||
            refused->second.fingerprint != fingerprint)
            return;
        BusyReason current = BusyReason::ServerLimit;
        refusalUntil = refused->second.until;
        if (!limitReached(current))
        {
            validatedFreshRetry = fresh;
        }
        else
        {
            if (refused->second.busyReason == uint16_t(current))
                Send(fd, peer, refused->second.response);
            else
            {
                busyReplies.erase(refused);
                SendBusy(fd, peer, client, message, fingerprint, bootstrapPort, current, refusalUntil);
            }
            return;
        }
    }
    auto challenge = challenges.end();
    if (fresh && !validatedFreshRetry)
    {
        challenge = challenges.find({hello.client, message.request});
        if (challenge == challenges.end() || challenge->second.port != bootstrapPort || challenge->second.until <= now ||
            (challenge->second.serviceTime ? challenge->second.peer.sin_addr.s_addr != peer.sin_addr.s_addr
                                           : !SamePeer(challenge->second.peer, peer)) ||
            !VerifyBootstrapProof(challenge->second.token, message.body.data()))
            return;
        refusalUntil = challenge->second.until;
    }
    if (clientBuckets.count(hello.client) == 0 && clientBuckets.size() >= 65536)
        return;
    BusyReason reason = BusyReason::ServerLimit;
    if (limitReached(reason))
    {
        if (challenge != challenges.end())
            challenges.erase(challenge);
        SendBusy(fd, peer, client, message, fingerprint, bootstrapPort, reason, refusalUntil);
        return;
    }
    if (!globalBucket.Take(std::min(maxSessions, 100u), std::min(maxSessions, 100u), now) ||
        !clientBuckets[hello.client].Take(1, 4, now))
        return;
    if (challenge != challenges.end())
        challenges.erase(challenge);
    if (!fresh && store.Admit(hello.client, message.request, fingerprint, peer.sin_addr.s_addr, ntohs(peer.sin_port),
                    static_cast<int64_t>(hello.time), utc, maxSessions) != Admission::Accepted)
        return;
    NoiseHandshake noise;
    Bytes payload;
    if (!noise.Start(false, publicKey, &privateKey) || !noise.Read(hello.noise, payload) || payload.empty() ||
        payload[0] == 0 || payload[0] > 16 || payload.size() != 1 + static_cast<size_t>(payload[0]) * 4)
        return;
    auto session = std::make_unique<Session>();
    Random(session->id.data(), session->id.size());
    if (sessions.count(session->id))
        return;
    session->client = hello.client;
    session->version = message.version;
    session->bindReplyPort = bootstrapPort;
    session->controlPeer = peer;
    session->controlFd = fd;
    session->pending = Reserve();
    if (!session->pending)
        return;
    bool valid = true;
    for (size_t i = 0; i < payload[0]; ++i)
        if (!Address(*session, Get32(payload.data() + 1 + i * 4)))
            valid = false;
    OpenReply parameters;
    parameters.session = session->id;
    Random(parameters.secret.data(), parameters.secret.size());
    parameters.challenge = session->pending->challenge;
    parameters.port = session->pending->port;
    for (const auto &address : session->addresses)
        parameters.addresses.push_back(address);
    Message response;
    response.operation = Operation::HelloReply;
    response.request = message.request;
    response.version = message.version;
    if (!valid || !noise.Write(EncodeOpenReply(parameters), response.body) || !noise.Complete() ||
        !noise.Hash(session->handshake))
    {
        Close(*session);
        return;
    }
    session->pending->keys = DeriveSession(parameters.secret, session->handshake, session->client, session->id);
    const auto supported = uint32_t(portStart) + 2 <= portEnd
        ? std::vector<uint16_t>{Revision20, Revision21} : std::vector<uint16_t>{Revision20};
    response.extension = EncodeProtocolOffer(response, session->pending->keys.controlS2C, supported);
    Bytes output = Seal(envelope, EncodeMessage(response));
    if (output.empty() || firstReplies.size() >= static_cast<size_t>(maxSessions) * 1024)
    {
        Close(*session);
        return;
    }
    firstReplies.emplace(std::make_pair(hello.client, message.request),
                         FirstReply{fingerprint, output, peer, now + std::chrono::minutes(10), bootstrapPort, 0});
    sessions.emplace(session->id, std::move(session));
    busyReplies.erase({hello.client, message.request});
    Send(fd, peer, output);
}

void V2Server::Impl::SendBusy(int fd, const sockaddr_in &peer, const ClientRecord &client, const Message &request,
                              const Bytes &fingerprint, uint16_t bootstrapPort, BusyReason reason, Clock::time_point until)
{
    if (request.version != ControlVersion::V21) return;
    Busy busy;
    busy.reason = reason;
    if (reason == BusyReason::InvitationLimit)
    {
        constexpr uint32_t granularity = 30000, maximum = 300000;
        busy.retryAfterMs = (std::min)(maximum, ((BusyRetryHintMs + granularity - 1) / granularity) * granularity);
    }
    const auto body = EncodeBusy(busy, client.secret, publicKey, client.id, request.request, fingerprint);
    if (body.empty())
        return;
    const Message response{Operation::Error, request.request, body, request.version};
    const auto output = Seal(envelope, EncodeMessage(response), 384, 384);
    if (output.empty())
        return;
    auto oldest = busyReplies.end();
    size_t owned = 0;
    for (auto it = busyReplies.begin(); it != busyReplies.end(); ++it)
    {
        if (it->first.first != client.id)
            continue;
        ++owned;
        if (oldest == busyReplies.end() || it->second.until < oldest->second.until)
            oldest = it;
    }
    if (owned >= size_t{8} && oldest != busyReplies.end())
        busyReplies.erase(oldest);
    if (busyReplies.size() >= BusyReplyLimit())
    {
        auto globalOldest = busyReplies.end();
        for (auto it = busyReplies.begin(); it != busyReplies.end(); ++it)
            if (globalOldest == busyReplies.end() || it->second.until < globalOldest->second.until)
                globalOldest = it;
        if (globalOldest != busyReplies.end())
            busyReplies.erase(globalOldest);
    }
    busyReplies.emplace(std::make_pair(client.id, request.request),
                        FirstReply{fingerprint, output, peer, until, bootstrapPort, uint16_t(reason)});
    Send(fd, peer, output);
}

void V2Server::Impl::Control(int fd, const sockaddr_in &peer, const uint8_t *data, size_t length)
{
    if (length > MaxControl || length < 40)
        return;
    const auto now = Clock::now();
    if (ipBuckets.count(peer.sin_addr.s_addr) == 0 && ipBuckets.size() >= 4096)
        return;
    if (!ipBuckets[peer.sin_addr.s_addr].Take(10, 20, now))
        return;
    Bytes outer;
    if (!Unseal(envelope, data, length, outer))
        return;
    const auto first = controls.find(portStart);
    const bool sessionControlPort = first == controls.end() || first->second != fd || pingPortCarriesControl;
    if (sessionControlPort && TrySessionControl(fd, peer, outer))
        return;
    Message message;
    const bool decoded = DecodeMessage(outer, message);
    if (decoded && (message.operation == Operation::Bootstrap || message.operation == Operation::ServiceBootstrap) &&
        length >= 384)
    {
        Bootstrap(fd, peer, message);
        return;
    }
    if (decoded && message.operation == Operation::FreshHello)
    {
        HelloRequest(fd, peer, message);
        return;
    }
    if (sessionControlPort && decoded && message.operation == Operation::Hello)
        HelloRequest(fd, peer, message);
}

bool V2Server::Impl::TrySessionControl(int fd, const sockaddr_in &peer, const Bytes &outer, Socket *binding)
{
    if (outer.size() < 18)
        return false;
    Id id{};
    std::copy_n(outer.begin(), 16, id.begin());
    const auto found = sessions.find(id);
    if (found == sessions.end())
        return false;
    auto &session = *found->second;
    Message message;
    uint64_t counter = 0;
    Id verified{};
    std::shared_ptr<Socket> socket;
    if (binding)
    {
        if (!session.pending || session.pending.get() != binding ||
            !UnsealControl(binding->keys.controlC2S, outer, verified, counter, message))
            return false;
        socket = session.pending;
    }
    else
    {
        if (session.active &&
            UnsealControl(session.active->keys.controlC2S, outer, verified, counter, message))
            socket = session.active;
        else if (session.pending &&
                 UnsealControl(session.pending->keys.controlC2S, outer, verified, counter, message))
            socket = session.pending;
        else
            return false;
    }
    if (verified != session.id || message.version != session.version ||
        message.operation >= Operation::Bootstrap || (binding && message.operation != Operation::Bind))
        return true;
    const auto input = EncodeMessage(message);
    const auto cached = session.replies.find(message.request);
    if (cached != session.replies.end())
    {
        if (cached->second.input == input && SamePeer(cached->second.peer, peer))
        {
            if (message.operation == Operation::Bind)
            {
                const auto daily = controls.find(
                    session.bindReplyPort ? session.bindReplyPort : DailyPort(schedule, static_cast<uint64_t>(std::time(nullptr)) / 86400, portStart, portEnd));
                if (daily != controls.end())
                    Send(daily->second, session.controlPeer, cached->second.output);
            }
            else
                Send(fd, peer, cached->second.output);
        }
        return true;
    }
    if (!socket->replay.Accept(counter) || session.replies.size() >= 1024)
        return true;
    Message response;
    response.operation = Operation::Error;
    response.request = message.request;
    response.version = session.version;
    bool closing = false;
    int responseFd = fd;
    sockaddr_in responsePeer = peer;
    switch (message.operation)
    {
    case Operation::Bind: {
        if (!binding || message.body.size() != 32 ||
            !std::equal(message.body.begin(), message.body.end(), socket->challenge.begin()))
            return true;
        const auto daily = controls.find(
            session.bindReplyPort ? session.bindReplyPort : DailyPort(schedule, static_cast<uint64_t>(std::time(nullptr)) / 86400, portStart, portEnd));
        if (daily == controls.end())
            return true;
        socket->peer = peer;
        socket->bound = true;
        Retire(session.active);
        session.active = session.pending;
        session.pending.reset();
        if (!session.diagnosticIdentity && !session.addresses.empty()) session.diagnosticIdentity = session.addresses.begin()->second;
        session.active->diagnosticIdentity = session.diagnosticIdentity;
        ++session.generation;
        if (session.version == ControlVersion::V21 && session.generation <= GenerationMask)
        {
            socket->adminSession = session.id;
            socket->adminGeneration = session.generation;
        }
        session.active->enabled.store(true);
        response.operation = Operation::Ready;
        responsePeer = session.controlPeer;
        responseFd = daily->second;
        dataSnapshotDirty = true;
        break;
    }
    case Operation::DiagnosticOpen:
        if (!message.body.empty() || !session.active || socket != session.active) return true;
        response.body = diagnostics.Authorize(session.active->diagnosticIdentity);
        response.operation = Operation::DiagnosticReply;
        break;
    case Operation::Status:
        if (!message.body.empty())
            return true;
        session.controlPeer = peer;
        session.controlFd = fd;
        response.operation = session.active ? Operation::Ready : Operation::Status;
        break;
    case Operation::AddAddress:
        if (message.body.size() != 4)
            return true;
        if (const auto address = Address(session, Get32(message.body.data())))
        {
            response.operation = Operation::AddressReply;
            response.body = message.body;
            Put32(response.body, address);
        }
        break;
    case Operation::Resume: {
        if (!session.active || socket != session.active || message.body.size() < 33 || message.body[32] > 16 ||
            message.body.size() != 33 + size_t(message.body[32]) * 4 ||
            !std::equal(message.body.begin(), message.body.begin() + 32, socket->keys.resume.begin()))
            return true;
        if (session.pending)
            return true;
        session.pending = Reserve();
        if (!session.pending)
            break;
        OpenReply parameters;
        parameters.session = session.id;
        parameters.port = session.pending->port;
        parameters.challenge = session.pending->challenge;
        Random(parameters.secret.data(), parameters.secret.size());
        for (size_t i = 0; i < message.body[32]; ++i)
        {
            if (!Address(session, Get32(message.body.data() + 33 + i * 4)))
            {
                Retire(session.pending);
                Publish();
                return true;
            }
        }
        for (const auto &address : session.addresses)
            parameters.addresses.push_back(address);
        session.pending->keys = DeriveSession(parameters.secret, session.handshake, session.client, session.id);
        session.controlPeer = peer;
        session.bindReplyPort = AdmissionPort(fd);
        session.controlFd = fd;
        response.operation = Operation::OpenReply;
        response.body = EncodeOpenReply(parameters);
        break;
    }
    case Operation::Close:
        if (!message.body.empty())
            return true;
        response.operation = Operation::Close;
        closing = true;
        break;
    default:
        return true;
    }
    if (response.operation == Operation::Ready && session.active)
    {
        Put64(response.body, session.active->accepted.load(std::memory_order_relaxed));
        const auto adminCapability = session.active->adminGeneration ? SessionAdminCapability : 0;
        Put64(response.body, session.generation | DataProbeCapability | adminCapability);
    }
    const auto output = SealControl(envelope, socket->keys.controlS2C, session.id, ++socket->outputCounter, response);
    session.replies.emplace(message.request,
                            Session::Cached{input, output, peer, Clock::now() + std::chrono::seconds(120)});
    session.activity = Clock::now();
    if (!closing)
        Publish();
    Send(responseFd, responsePeer, output);
    if (closing)
    {
        Close(session);
        sessions.erase(found);
        Publish();
    }
    return true;
}

void V2Server::Impl::DataLoop()
{
    std::array<uint8_t, 65536> buffer{};
    std::array<std::array<uint8_t, 65536>, 16> receiveBuffers{};
    std::array<mmsghdr, 16> messages{};
    std::array<iovec, 16> parts{};
    std::array<sockaddr_in, 16> peers{};
    struct InFlight
    {
        Socket &socket;
        bool active;
        explicit InFlight(Socket &value) : socket(value), active(false)
        {
            socket.inFlight.fetch_add(1);
            active = socket.enabled.load();
        }
        ~InFlight()
        {
            socket.inFlight.fetch_sub(1);
        }
    };
    Bytes plaintext, encrypted;
    std::vector<Bytes> fragments;
    Bytes icmp;
    plaintext.reserve(65536);
    encrypted.reserve(65536);
    std::shared_ptr<const DataSnapshot> snapshot;
    std::vector<pollfd> descriptors;
    while (dataRunning.load(std::memory_order_relaxed))
    {
        const auto current = std::atomic_load(&dataSnapshot);
        if (snapshot != current)
        {
            snapshot = current;
            descriptors.clear();
            descriptors.push_back({tun, POLLIN, 0});
            for (const auto &socket : snapshot->sockets)
                descriptors.push_back({socket->fd, POLLIN, 0});
        }
        const int ready = poll(descriptors.data(), descriptors.size(), 50);
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready <= 0)
            continue;
        for (size_t index = 0; index < descriptors.size(); ++index)
        {
            if (!(descriptors[index].revents & POLLIN))
                continue;
            size_t received = 16;
            if (index != 0)
            {
                for (size_t i = 0; i < messages.size(); ++i)
                {
                    parts[i] = {receiveBuffers[i].data(), receiveBuffers[i].size()};
                    messages[i] = {};
                    messages[i].msg_hdr.msg_name = &peers[i];
                    messages[i].msg_hdr.msg_namelen = sizeof(peers[i]);
                    messages[i].msg_hdr.msg_iov = &parts[i];
                    messages[i].msg_hdr.msg_iovlen = 1;
                }
                const int count = recvmmsg(descriptors[index].fd, messages.data(),
                                           static_cast<unsigned>(messages.size()), MSG_DONTWAIT, nullptr);
                if (count <= 0)
                {
                    if (count < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                    {
                        lastUdpReceiveError.store(errno, std::memory_order_relaxed);
                        udpReceiveErrors.fetch_add(1, std::memory_order_relaxed);
                    }
                    continue;
                }
                received = static_cast<size_t>(count);
            }
            for (size_t batch = 0; batch < received; ++batch)
            {
                if (index == 0)
                {
                    const auto length = read(tun, buffer.data(), buffer.size());
                    if (length <= 0)
                    {
                        if (length < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                        {
                            lastTunReadError.store(errno, std::memory_order_relaxed);
                            tunReadErrors.fetch_add(1, std::memory_order_relaxed);
                        }
                        break;
                    }
                    if (static_cast<size_t>(length) > MaxInner)
                    {
                        if (!FragmentInner(buffer.data(), static_cast<size_t>(length), fragments, icmp))
                            continue;
                        if (!icmp.empty())
                        {
                            WriteTun(icmp.data(), icmp.size());
                            continue;
                        }
                        for (const auto &fragment : fragments)
                        {
                            const auto route = snapshot->routes.find(Get32(fragment.data() + 16));
                            if (route == snapshot->routes.end())
                                continue;
                            auto &socket = *route->second.socket;
                            InFlight operation(socket);
                            if (!operation.active)
                                continue;
                            if (EncryptData(socket.keys.dataS2C, socket.keys.prefixS2C, fragment.data(),
                                            fragment.size(), encrypted))
                                SendDataToClient(socket, encrypted);
                        }
                        continue;
                    }
                    size_t actual = 0;
                    bool keepalive = false;
                    if (!ValidateInner(buffer.data(), static_cast<size_t>(length), actual, keepalive) || keepalive ||
                        actual != static_cast<size_t>(length))
                        continue;
                    const auto route = snapshot->routes.find(Get32(buffer.data() + 16));
                    if (route == snapshot->routes.end())
                        continue;
                    diagnostics.Inbound(buffer.data(), actual);
                    auto &socket = *route->second.socket;
                    InFlight operation(socket);
                    if (!operation.active)
                        continue;
                    diagnostics.LoadPacket(miga::diagnostics::LoadCounters::TunRead, buffer.data(), actual, socket.diagnosticIdentity);
                    const bool sent = EncryptData(socket.keys.dataS2C, socket.keys.prefixS2C, buffer.data(), actual, encrypted) && SendDataToClient(socket, encrypted);
                    diagnostics.LoadPacket(miga::diagnostics::LoadCounters::WireSent, buffer.data(), actual, socket.diagnosticIdentity, sent);
                }
                else
                {
                    auto &socket = *snapshot->sockets[index - 1];
                    InFlight operation(socket);
                    if (!operation.active || (messages[batch].msg_hdr.msg_flags & MSG_TRUNC))
                        continue;
                    const auto &peer = peers[batch];
                    const auto length = messages[batch].msg_len;
                    if (!SamePeer(socket.peer, peer) || !DecryptData(socket.keys.dataC2S, socket.keys.prefixC2S,
                                                                     receiveBuffers[batch].data(), length, plaintext))
                        continue;
                    const auto kind = ClassifyDataRecord(plaintext.front());
                    if (kind == DataRecordKind::AdminRequest || kind == DataRecordKind::AdminReply)
                    {
                        if (kind == DataRecordKind::AdminRequest)
                            QueueSessionAdmin(snapshot->sockets[index - 1], plaintext);
                        continue;
                    }
                    size_t actual = 0;
                    bool keepalive = false;
                    if (!ValidateInner(plaintext.data(), plaintext.size(), actual, keepalive))
                        continue;
                    if (keepalive)
                    {
                        if (HandleClientDataRecord(socket.keys, plaintext, encrypted, socket.received, socket.accepted))
                            SendDataToClient(socket, encrypted);
                        continue;
                    }
                    const auto address = snapshot->routes.find(Get32(plaintext.data() + 12));
                    if (address == snapshot->routes.end() || address->second.socket.get() != &socket)
                        continue;
                    socket.received.store(Clock::now().time_since_epoch().count(), std::memory_order_relaxed);
                    socket.accepted.fetch_add(1, std::memory_order_relaxed);
                    if (diagnostics.Echo(plaintext.data(), actual, socket.diagnosticIdentity,
                                         [&](uint8_t *packet, size_t size) {
                                             return EncryptData(socket.keys.dataS2C, socket.keys.prefixS2C, packet,
                                                               size, encrypted) &&
                                                    SendDataToClient(socket, encrypted);
                                         }))
                        continue;
                    diagnostics.LoadPacket(miga::diagnostics::LoadCounters::ServerReceived, plaintext.data(), actual, socket.diagnosticIdentity);
                    const auto watch = diagnostics.Outbound(plaintext.data(), actual, socket.diagnosticIdentity);
                    const auto header = size_t(plaintext[0] & 15) * 4;
                    if (watch && !(Get16(plaintext.data() + 6) & 0x1fff))
                        diagnostics.TunMapped(watch, Get16(plaintext.data() + header));
                    const bool written = WriteTun(plaintext.data(), actual);
                    diagnostics.TunWritten(watch, written, plaintext.data(), actual);
                    diagnostics.LoadPacket(miga::diagnostics::LoadCounters::TunWritten, plaintext.data(), actual, socket.diagnosticIdentity, written);
                }
            }
        }
    }
}

void V2Server::Impl::ExpireProbes(Clock::time_point now)
{
    for (auto it = probeTickets.begin(); it != probeTickets.end();)
        if (it->second.expires <= now)
            it = probeTickets.erase(it);
        else
            ++it;
}

Json V2Server::Impl::PrepareProbe(const ClientId *initiator, const std::shared_ptr<Socket> &socket)
{
    const auto now = Clock::now();
    ExpireProbes(now);
    if (initiator && !socket)
        return Json{{"error", "permission_denied"}};
    if (socket && !ActiveAdminSocket(*socket))
        return Json{{"error", "session_changed"}};
    if (!controls.count(portStart))
        return Json{{"error", "probe_unavailable"}};
    if (probeTickets.size() >= 16)
        return Json{{"error", "probe_busy"}};
    Id id;
    Random(id.data(), id.size());
    auto [entry, inserted] = probeTickets.try_emplace(id);
    if (!inserted)
        return Json{{"error", "probe_busy"}};
    Random(entry->second.key.data(), entry->second.key.size());
    entry->second.expires = now + std::chrono::seconds(15);
    if (initiator)
    {
        entry->second.initiator = *initiator;
        entry->second.socket = socket;
    }
    return Json{{"port", portStart}, {"id", Base64(id.data(), id.size())},
                {"key", Base64(entry->second.key.data(), entry->second.key.size())}};
}

bool V2Server::Impl::HandleProbe(int fd, const sockaddr_in &peer, const uint8_t *data, size_t size)
{
    if (probeTickets.empty() || size < ProbeMinSize || size > ProbeMaxSize)
        return false;
    Id id;
    std::copy_n(data, id.size(), id.begin());
    auto found = probeTickets.find(id);
    if (found == probeTickets.end())
        return false;
    if (found->second.expires <= Clock::now())
    {
        probeTickets.erase(found);
        return true;
    }
    if (found->second.initiator)
    {
        const auto owner = found->second.socket.lock();
        if (!owner || !ActiveAdminSocket(*owner))
        {
            probeTickets.erase(found);
            return true;
        }
    }
    const auto bodySize = size - ProbeTagSize;
    const auto request = ProbeTag(found->second.key, 0, data, bodySize);
    if (sodium_memcmp(request.data(), data + bodySize, request.size()) != 0)
        return true;
    Bytes reply(size);
    Random(reply.data(), bodySize);
    const auto response = ProbeTag(found->second.key, 1, reply.data(), bodySize, &request);
    probeTickets.erase(found);
    std::copy(response.begin(), response.end(), reply.begin() + bodySize);
    Send(fd, peer, reply);
    return true;
}

void V2Server::Impl::QueueSessionAdmin(const std::shared_ptr<Socket> &socket, const Bytes &plaintext)
{
    if (!socket->adminGeneration)
        return;
    AdminRecord request;
    const auto now = Clock::now();
    if (!ReadAdminRecord(socket->keys, plaintext, false, socket->adminGeneration, socket->adminReplay, request) ||
        !socket->adminRate.Take(12, 16, now))
        return;
    std::unique_lock lock(adminQueueMutex, std::try_to_lock);
    if (lock && adminQueue.size() < SessionAdminQueueLimit)
        adminQueue.push_back({socket, std::move(request), now});
}

void V2Server::Impl::ExpireAdminResults(Clock::time_point now)
{
    for (auto item = adminResults.begin(); item != adminResults.end();)
    {
        if (item->second.until <= now)
            item = adminResults.erase(item);
        else
            ++item;
    }
}

bool V2Server::Impl::ActiveAdminSocket(const Socket &socket) const
{
    const auto active = sessions.find(socket.adminSession);
    return active != sessions.end() && active->second->active.get() == &socket &&
           active->second->generation == socket.adminGeneration && active->second->version == ControlVersion::V21 &&
           socket.bound && socket.enabled.load();
}

bool V2Server::Impl::SubmitAdmin(std::function<void()> work)
{
    if (!adminStore)
    {
        work();
        return true;
    }
    {
        std::lock_guard lock(adminWorkMutex);
        if (adminStopping || adminWork.size() >= SessionAdminQueueLimit) return false;
        adminWork.push_back(std::move(work));
    }
    adminWorkReady.notify_one();
    return true;
}

bool V2Server::Impl::StartAdminWorker()
{
    const int wake = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    auto peer = std::make_unique<ClientStore>();
    if (wake < 0 || !store.OpenAdminConnection(*peer))
    {
        if (wake >= 0) close(wake);
        return false;
    }
    adminWake = wake;
    adminStore = std::move(peer);
    adminStopped = false;
    adminStopping = false;
    adminWorker = std::thread([this] { AdminWorkerLoop(); });
    return true;
}

void V2Server::Impl::AdminWorkerLoop()
{
    auto checkpoint = Clock::now() + std::chrono::seconds(30);
    for (;;)
    {
        std::function<void()> work;
        {
            std::unique_lock lock(adminWorkMutex);
            adminWorkReady.wait_until(lock, checkpoint, [this] { return adminStopping || !adminWork.empty(); });
            if (adminStopping && adminWork.empty()) break;
            if (!adminWork.empty())
            {
                work = std::move(adminWork.front());
                adminWork.pop_front();
            }
        }
        if (work) work();
        if (Clock::now() >= checkpoint)
        {
            adminStore->Checkpoint();
            checkpoint = Clock::now() + std::chrono::seconds(30);
        }
    }
    adminStore->Checkpoint();
    adminStopped = true;
    WakeControlOwner();
}

void V2Server::Impl::WakeControlOwner()
{
    while (eventfd_write(adminWake, 1) != 0 && errno == EINTR) {}
}

void V2Server::Impl::RunControlWork()
{
    eventfd_t notifications;
    eventfd_read(adminWake, &notifications);
    std::function<void()> action;
    {
        std::lock_guard lock(adminWorkMutex);
        action = std::move(controlWork);
    }
    if (action) action();
}

void V2Server::Impl::StopAdminWorker()
{
    adminStopping = true;
    adminWorkReady.notify_one();
    while (!adminStopped)
    {
        pollfd wake{adminWake, POLLIN, 0};
        if (poll(&wake, 1, 100) > 0) RunControlWork();
    }
    adminWorker.join();
    adminStore.reset();
    close(adminWake);
    adminWake = -1;
    store.RestoreControlTimeout();
    adminStopping = false;
}

void V2Server::Impl::PollSessionAdmin(Clock::time_point now)
{
    if (!adminStore)
        ExpireAdminResults(now);
    for (int batch = 0; batch < 8; ++batch)
    {
        RemoteAdminRequest request;
        {
            std::lock_guard lock(adminQueueMutex);
            if (adminQueue.empty())
                return;
            request = std::move(adminQueue.front());
            adminQueue.pop_front();
        }
        auto &socket = *request.socket;
        if (!ActiveAdminSocket(socket) || Clock::now() - request.received >= std::chrono::seconds(4))
            continue;
        const auto replyBudget = std::min<size_t>(request.record.replyBudget,
                                                   AdminRouteDatagramLimit(socket.fd, socket.port, socket.peer));
        if (replyBudget < MinAdminDatagram)
            continue;
        const auto client = sessions.at(socket.adminSession)->client;
        SubmitAdmin([this, request = std::move(request), client, replyBudget]() mutable {
            Json result{{"error", "invalid_request"}};
            try
            {
                if (adminStopping || Clock::now() - request.received >= std::chrono::seconds(4))
                    result = Json{{"error", "admin_busy"}};
                else if (!OnControlOwner([&] { return ActiveAdminSocket(*request.socket); }))
                    return;
                else
                {
                    bool duplicateField = false;
                    std::set<std::string> fields;
                    const auto command = Json::parse(request.record.payload, [&](int depth, Json::parse_event_t event, Json &value) {
                        if (depth == 1 && event == Json::parse_event_t::key)
                            duplicateField |= !fields.insert(value.get<std::string>()).second;
                        return true;
                    }, false);
                    if (!duplicateField && ValidSessionAdminRequest(command))
                        result = ExecuteAdminCommand(command, &client, request.record.operation,
                                                     replyBudget - AdminDatagramOverhead, request.socket);
                }
            }
            catch (...)
            {
                result = Json{{"error", "invalid_request"}};
            }
            OnControlOwner([&] { ReplySessionAdmin(*request.socket, std::move(request.record), result, replyBudget); });
        });
    }
}

void V2Server::Impl::ReplySessionAdmin(Socket &socket, AdminRecord record, const Json &result, size_t replyBudget)
{
    if (!ActiveAdminSocket(socket) || socket.adminOutputCounter == std::numeric_limits<uint64_t>::max())
        return;
    auto payload = result.dump(-1, ' ', false, Json::error_handler_t::replace);
    if (payload.size() > replyBudget - AdminDatagramOverhead)
        payload = R"({"error":"response_too_large"})";
    record.requestSequence = record.sequence;
    record.payload.assign(payload.begin(), payload.end());
    Bytes datagram;
    if (EncryptAdminRecord(socket.keys, true, socket.adminGeneration, ++socket.adminOutputCounter,
                           record, datagram, replyBudget))
        SendDataToClient(socket, datagram);
}

Json V2Server::Impl::AdminCommand(const Json &command, uid_t peerUid)
{
    if (peerUid != geteuid())
        return Json{{"error", "permission_denied"}};
    if (!command.contains("request_id"))
        return DispatchAdminCommand(command, nullptr, {}, AdminResponseLimit);
    Id request{};
    if (!ReadAdminId(command.at("request_id").get<std::string>(), request))
        return Json{{"error", "invalid_request"}};
    auto canonical = command;
    canonical.erase("request_id");
    if (canonical["operation"] == "add_once")
        canonical["operation"] = "add";
    if (canonical["scope"] == "client_roles")
        canonical["scope"] = "client";
    if (!ValidSessionAdminRequest(canonical))
        return Json{{"error", "invalid_request"}};
    return ExecuteAdminCommand(canonical, nullptr, request, AdminResponseLimit);
}

Json V2Server::Impl::ExecuteAdminCommand(const Json &command, const ClientId *initiator, const Id &operationId,
                                         size_t maximumPayload, const std::shared_ptr<Socket> &socket)
{
    auto &database = AdminDatabase();
    ExpireAdminResults(Clock::now());
    auto dispatched = command;
    const auto scope = dispatched.value("scope", std::string("client"));
    const auto operation = dispatched.at("operation").get<std::string>();
    dispatched["scope"] = scope;
    if (scope == "control_ports")
    {
        if (initiator)
        {
            const auto authorized = database.ReadActiveAdmin(*initiator);
            if (!authorized)
                return Json{{"error", "database_unavailable"}};
            if (!*authorized)
                return Json{{"error", "permission_denied"}};
        }
        return OnControlOwner([&] { return ControlPortCommand(dispatched, initiator, &operationId, socket); });
    }
    const bool issuing = scope == "client" && operation == "add";
    const bool prepare = scope == "udp_probe" && operation == "prepare";
    const bool mutation = issuing || prepare || operation == "update" || operation == "revoke" ||
                          operation == "disconnect" || operation == "set" || operation == "sync_time";
    if (issuing)
    {
        dispatched["operation"] = "add_once";
        dispatched["request_id"] = AdminOperationKey(operationId);
    }
    const auto key = std::make_pair(initiator ? std::optional<Id>(*initiator) : std::nullopt, operationId);
    const auto now = Clock::now();
    bool remember = false;
    const auto lookup = [&]() -> std::optional<Json> {
        if (!mutation)
        {
            const auto recorded = initiator ? database.HasAdminMutation(*initiator, operationId)
                                            : database.HasLocalAdminMutation(operationId);
            if (!recorded)
                return Json{{"error", "database_unavailable"}};
            if (*recorded)
                return Json{{"error", "request_conflict"}};
        }
        const auto previous = adminResults.find(key);
        if (previous != adminResults.end() && previous->second.until > now)
        {
            if (previous->second.command != command)
                return Json{{"error", "request_conflict"}};
            if (prepare && previous->second.result.contains("id"))
            {
                return OnControlOwner([&]() -> Json {
                    ExpireProbes(now);
                    const auto ticket = probeTickets.find(previous->second.probe);
                    if (ticket == probeTickets.end() || (initiator && ticket->second.socket.lock() != socket))
                        return Json{{"error", "probe_expired"}};
                    return previous->second.result;
                });
            }
            if (issuing || (!mutation && previous->second.maximumPayload != maximumPayload))
                return std::nullopt;
            return previous->second.result;
        }
        if (!mutation)
        {
            remember = adminResults.size() < SessionAdminCacheLimit / 2;
            return std::nullopt;
        }
        if (adminResults.size() >= SessionAdminCacheLimit)
            return Json{{"error", "admin_busy"}};
        if (scope == "server" && operation == "sync_time" && timeSync.valid() &&
            timeSync.wait_for(std::chrono::seconds(0)) != std::future_status::ready)
            return Json{{"error", "admin_busy"}};
        const auto canonical = command.dump();
        const auto fingerprint = Hmac(envelope, reinterpret_cast<const uint8_t *>(canonical.data()), canonical.size());
        switch (initiator ? database.ClaimAdminMutation(*initiator, operationId, fingerprint)
                          : database.ClaimLocalAdminMutation(operationId, fingerprint))
        {
        case AdminMutationClaim::Conflict: return Json{{"error", "request_conflict"}};
        case AdminMutationClaim::Full: return Json{{"error", "operation_history_full"}};
        case AdminMutationClaim::Unavailable: return Json{{"error", "database_unavailable"}};
        case AdminMutationClaim::Existing:
            if (prepare)
                return Json{{"error", "probe_expired"}};
            if (!issuing)
                return Json{{"error", "operation_outcome_unknown"}};
            break;
        case AdminMutationClaim::New: break;
        }
        remember = true;
        return std::nullopt;
    };
    auto result = DispatchAdminCommand(dispatched, initiator, lookup, maximumPayload, socket);
    if (remember)
    {
        Id probe{};
        if (prepare && result.contains("id"))
            ReadEncodedId(result.at("id").get<std::string>(), probe);
        adminResults.insert_or_assign(key, RemoteAdminResult{
            command, issuing ? Json() : result, now + (prepare ? std::chrono::seconds(15) : SessionAdminRetention),
            probe, maximumPayload});
    }
    return result;
}

Json V2Server::Impl::SessionAdminCommand(const Session &session, const Socket &socket, const Json &command,
                                        const AdminCacheLookup &lookup, size_t maximumPayload, const Id *operationId)
{
    const auto entry = sessions.find(session.id);
    if (entry == sessions.end() || entry->second.get() != &session || session.active.get() != &socket ||
        !socket.bound || !socket.enabled.load())
        return Json{{"error", "permission_denied"}};
    if (operationId)
        return ExecuteAdminCommand(command, &session.client, *operationId, maximumPayload, entry->second->active);
    return DispatchAdminCommand(command, &session.client, lookup, maximumPayload, entry->second->active);
}

bool V2Server::Impl::ApplyDns(const std::string &dns)
{
    const auto prefix = "-A MIGA_V2_DNS -i tun_miga -s " + cidr;
    const std::string destination = " -p udp --dport 53 -j DNAT --to-destination ";
    std::string rules = "*nat\n-F MIGA_V2_DNS\n";
    if (dns.empty())
    {
        for (const auto *network : {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"})
            rules += prefix + " -d " + network + destination + "8.8.8.8\n";
    }
    else
        rules += prefix + destination + dns + "\n";
    rules += "COMMIT\n";
    int input[2];
    if (rules.size() > 4096 || pipe2(input, O_CLOEXEC) != 0)
        return false;
    const bool written = WriteAll(input[1], rules);
    close(input[1]);
    const bool applied = written && Command({"iptables-restore", "--wait", "3", "--noflush"}, nullptr, input[0]) == 0;
    close(input[0]);
    return applied;
}

void V2Server::Impl::ReconcileDns()
{
    if (!dnsReconcilePending || adminStopping)
        return;
    const int lock = open(settingsUpdateLockPath, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (lock < 0)
        return;
    if (flock(lock, LOCK_EX | LOCK_NB) == 0)
        dnsReconcilePending = !ApplyDns(settings.value("dns_server", std::string()));
    close(lock);
}

Json V2Server::Impl::SettingsCommand(const Json &command, const std::string &operation)
{
    const auto snapshot = [this]() {
        return Json{{"max_sessions", OnControlOwner([this] { return maxSessions; })}, {"dns_server", settings.value("dns_server", std::string())},
                    {"log_level", settings.value("log_level", std::string("info"))},
                    {"revision", settings.value("admin_settings_revision", uint64_t{0})},
                    {"dns_reconcile_pending", dnsReconcilePending.load()}};
    };
    if (operation == "get")
        return snapshot();
    if (operation != "set")
        return Json{{"error", "unknown_operation"}};
    const bool hasDns = command.contains("dns_server"), hasLog = command.contains("log_level");
    if (!command.contains("max_sessions") && !hasDns && !hasLog)
        return Json{{"error", "invalid_request"}};
    if ((hasDns || hasLog) && !command.contains("revision"))
        return Json{{"error", "revision_required"}};
    if ((hasDns || hasLog) && !firewall)
        return Json{{"error", "server_not_running"}};
    if (dnsReconcilePending.load())
        return Json{{"error", "dns_reconcile_pending"}};
    struct UpdateLock
    {
        int fd;
        ~UpdateLock() { if (fd >= 0) close(fd); }
    } lock{open(settingsUpdateLockPath, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600)};
    if (lock.fd < 0 || flock(lock.fd, LOCK_EX | LOCK_NB) != 0)
        return Json{{"error", "settings_update_busy"}};
    const auto slash = configPath.find_last_of('/');
    const auto parentPath = slash == std::string::npos ? "." : configPath.substr(0, slash);
    if (PortRecoveryPending(parentPath))
        return Json{{"error", "control_port_recovery_required"}};
    Json updated;
    {
        std::ifstream input(configPath);
        if (!input || !(input >> updated) || updated.value("protocol", 0) != 2)
            return Json{{"error", "config_read_failed"}};
    }
    const auto revision = updated.value("admin_settings_revision", uint64_t{0});
    auto changes = updated.value("admin_settings_field_revisions", Json::object());
    if (revision >= static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) ||
        (command.contains("revision") && (!ValidUnsigned(command.at("revision"), std::numeric_limits<int64_t>::max()) ||
                                         command.at("revision").get<uint64_t>() > revision)))
        return Json{{"error", "revision_conflict"}};
    for (const auto *field : {"max_sessions", "dns_server", "log_level"})
    {
        const auto lastChange = changes.value(field, revision);
        if (command.contains(field) && lastChange > command.value("revision", revision))
            return Json{{"error", "revision_conflict"}};
        changes[field] = command.contains(field) ? revision + 1 : lastChange;
    }
    const auto ports = updated.value("control_ports", Json::array({10000, 15000}));
    const auto first = ports.at(0).get<int>(), last = ports.at(1).get<int>();
    if (command.contains("max_sessions") && !ValidUnsigned(command.at("max_sessions"), 512))
        return Json{{"error", "invalid_limit"}};
    const auto limit = command.value("max_sessions", updated.value("max_sessions", 64u));
    if (first < 1024 || last > 65535 || first > last || !limit || limit > 512 ||
        limit * 8 > static_cast<uint32_t>(64512 - (last - first + 1)))
        return Json{{"error", "invalid_limit"}};
    const auto dns = command.value("dns_server", updated.value("dns_server", std::string()));
    in_addr dnsAddress{};
    if (!dns.empty() && (dns.find('\0') != std::string::npos || inet_pton(AF_INET, dns.c_str(), &dnsAddress) != 1))
        return Json{{"error", "invalid_dns_server"}};
    const auto level = command.value("log_level", updated.value("log_level", std::string("info")));
    if (level != "none" && LogLevel(level) == LOGGER_LEVEL_NONE)
        return Json{{"error", "invalid_log_level"}};
    const auto previousDns = settings.value("dns_server", std::string());
    const bool dnsChanged = firewall && dns != previousDns;
    if (command.contains("max_sessions")) updated["max_sessions"] = limit;
    if (hasDns) updated["dns_server"] = dns;
    if (hasLog) updated["log_level"] = level;
    updated["admin_settings_revision"] = revision + 1;
    updated["admin_settings_field_revisions"] = std::move(changes);
    const auto bytes = updated.dump(2) + "\n";
    std::string temporary = configPath + ".v2.XXXXXX";
    const int file = mkostemp(temporary.data(), O_CLOEXEC);
    if (file < 0)
        return Json{{"error", "config_write_failed"}};
    const bool written = WriteAll(file, bytes) && fsync(file) == 0;
    const bool closed = close(file) == 0;
    if (!written || !closed)
    {
        unlink(temporary.c_str());
        return Json{{"error", "config_write_failed"}};
    }
    const int parent = open(parentPath.c_str(), O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    if (parent < 0)
    {
        unlink(temporary.c_str());
        return Json{{"error", "config_write_failed"}};
    }
    if (dnsChanged && !ApplyDns(dns))
    {
        dnsReconcilePending = true;
        close(parent);
        unlink(temporary.c_str());
        return Json{{"error", "dns_apply_failed"}};
    }
    if (rename(temporary.c_str(), configPath.c_str()) != 0)
    {
        dnsReconcilePending = dnsChanged && !ApplyDns(previousDns);
        close(parent);
        unlink(temporary.c_str());
        return Json{{"error", "config_write_failed"}};
    }
    const bool durable = fsync(parent) == 0;
    close(parent);
    settings = std::move(updated);
    OnControlOwner([&] { maxSessions = limit; });
    logger.setLevel(LogLevel(level));
    return durable ? snapshot() : Json{{"error", "config_sync_failed"}};
}

Json V2Server::Impl::ServerCommand(const std::string &operation)
{
    if (operation == "version")
        return Json{{"version", ServerVersion}};
    if (operation == "status")
        return OnControlOwner([&] {
            return Json{{"running", adminBound}, {"version", ServerVersion}, {"sessions", sessions.size()},
                        {"max_sessions", maxSessions}, {"dns_reconcile_pending", dnsReconcilePending.load()}};
        });
    if (operation == "network")
    {
        if (!adminBound)
            return Json{{"error", "server_not_running"}};
        return Json{{"interface", interface}, {"tun", "tun_miga"}, {"udp_receive_errors", udpReceiveErrors.load()},
                    {"udp_send_errors", udpSendErrors.load()}, {"tun_read_errors", tunReadErrors.load()},
                    {"tun_write_errors", tunWriteErrors.load()}, {"diagnostics", diagnostics.active.load()}};
    }
    if (operation != "time" && operation != "sync_time")
        return Json{{"error", "unknown_operation"}};
    if (timeSync.valid() && timeSync.wait_for(std::chrono::seconds(0)) == std::future_status::ready)
        timeSyncResult = timeSync.get() ? "requested" : "failed";
    if (operation == "time")
    {
        timex clock{};
        const int state = adjtimex(&clock);
        return Json{{"unix_time", std::time(nullptr)}, {"ntp_synchronized", state < 0 ? Json(nullptr) : Json(state != TIME_ERROR)},
                    {"sync_request", timeSyncResult}};
    }
    if (!adminBound)
        return Json{{"error", "server_not_running"}};
    if (timeSync.valid())
        return Json{{"error", "admin_busy"}};
    timeSync = std::async(std::launch::async, [] {
        if (RunCommand({"systemctl", "is-active", "--quiet", "chrony.service", "chronyd.service"}))
            return RunCommand({"chronyc", "makestep", "0.1", "1"}) && RunCommand({"chronyc", "burst", "1/2"});
        if (RunCommand({"systemctl", "is-active", "--quiet", "systemd-timesyncd.service"}))
            return RunCommand({"systemctl", "restart", "systemd-timesyncd.service"});
        std::string state;
        if (!Capture({"timedatectl", "show", "--property=NTP", "--value"}, state) || state != "no\n")
            return false;
        return RunCommand({"timedatectl", "--no-ask-password", "set-ntp", "true"});
    });
    timeSyncResult = "running";
    return Json{{"ok", true}, {"sync_request", timeSyncResult}};
}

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
                            {"protocol", session.version == ControlVersion::V21 ? "2.1" : "2.0"}});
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
    Close(*target->second);
    sessions.erase(target);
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
        return OnControlOwner([&] { return ControlPortCommand(command, initiator, nullptr, socket); });
    if (scope == "settings")
        return SettingsCommand(command, operation);
    if (scope == "server")
        return ServerCommand(operation);
    if (scope == "session")
        return OnControlOwner([&] { return SessionsCommand(command, operation, initiator, maximumPayload); });
    if (scope != "client" && scope != "client_roles")
        return Json{{"error", "unknown_scope"}};
    if (operation == "list")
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
    if (operation == "capabilities")
        return Json{{"add_request_id", true}, {"client_roles", true}, {"management", 1},
                    {"control_ports", 1}, {"scopes", {"client", "session", "settings", "server", "udp_probe", "control_ports"}}};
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

void V2Server::Impl::PollAdmin(bool acceptReady)
{
    const auto now = Clock::now();
    for (size_t batch = 0; acceptReady && batch < 8 && adminPending.size() < 32; ++batch)
    {
        const int connection = accept4(admin, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (connection < 0)
            break;
        ucred credentials{};
        socklen_t size = sizeof(credentials);
        if (getsockopt(connection, SOL_SOCKET, SO_PEERCRED, &credentials, &size) != 0 || credentials.uid != geteuid())
        {
            close(connection);
            continue;
        }
        adminPending.emplace(connection, LocalAdminRequest{now + std::chrono::milliseconds(500), credentials.uid});
    }
    size_t handled = 0;
    for (auto it = adminPending.begin(); it != adminPending.end() && handled < 8;)
    {
        const int connection = it->first;
        const auto request = it->second;
        std::array<char, 4097> data{};
        const auto count = recv(connection, data.data(), data.size(), MSG_DONTWAIT | MSG_TRUNC);
        if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) && now < request.deadline)
        {
            ++it;
            continue;
        }
        ++handled;
        it = adminPending.erase(it);
        if (count <= 0)
        {
            close(connection);
            continue;
        }
        if (count > 4096)
        {
            ReplyLocalAdmin(connection, Json{{"error", "request_too_large"}});
            continue;
        }
        const std::string payload(data.data(), static_cast<size_t>(count));
        if (!SubmitAdmin([this, connection, payload, uid = request.uid] {
            Json response{{"error", "admin_busy"}};
            if (!adminStopping)
                try { response = AdminCommand(Json::parse(payload), uid); }
                catch (...) { response = Json{{"error", "invalid_request"}}; }
            ReplyLocalAdmin(connection, response);
        }))
            ReplyLocalAdmin(connection, Json{{"error", "admin_busy"}});
    }
}

void V2Server::Impl::ReplyLocalAdmin(int connection, const Json &result)
{
    const auto text = result.dump(-1, ' ', false, Json::error_handler_t::replace);
    const auto sent = send(connection, text.data(), text.size(), MSG_NOSIGNAL);
    if (sent != static_cast<ssize_t>(text.size()))
    {
        const int error = sent < 0 ? errno : EIO;
        logger.log(LOGGER_LEVEL_WARNING, "admin_response_send_failed errno=" + std::to_string(error));
    }
    close(connection);
}

void V2Server::Impl::Run(const std::atomic<bool> &running)
{
    if (!StartAdminWorker())
    {
        logger.log(LOGGER_LEVEL_ERROR, "admin_worker_unavailable");
        return;
    }
    dataRunning = true;
    dataWorker = std::thread([this] { DataLoop(); });
    std::array<uint8_t, 65536> buffer{};
    while (running.load(std::memory_order_relaxed))
    {
        std::vector<pollfd> descriptors;
        descriptors.push_back({adminPending.size() < 32 ? admin : -1, POLLIN, 0});
        std::vector<std::shared_ptr<Socket>> pending;
        for (const auto &entry : controls)
            descriptors.push_back({entry.second, POLLIN, 0});
        const size_t controlEnd = descriptors.size();
        const auto pingListener = controls.find(portStart);
        const int pingFd = pingListener != controls.end() ? pingListener->second : -1;
        for (const auto &entry : sessions)
            if (entry.second->pending)
            {
                pending.push_back(entry.second->pending);
                descriptors.push_back({entry.second->pending->fd, POLLIN, 0});
            }
        const size_t udpEnd = descriptors.size();
        descriptors.push_back({adminWake, POLLIN, 0});
        for (const auto &entry : adminPending)
            descriptors.push_back({entry.first, POLLIN, 0});
        if (poll(descriptors.data(), descriptors.size(), 100) > 0)
        {
            const auto readyAt = Clock::now();
            for (size_t i = 1; i < udpEnd; ++i)
            {
                if (!(descriptors[i].revents & POLLIN))
                    continue;
                for (size_t batch = 0; batch < 16; ++batch)
                {
                    sockaddr_in peer{};
                    socklen_t peerLength = sizeof(peer);
                    const auto length = recvfrom(descriptors[i].fd, buffer.data(), buffer.size(), MSG_DONTWAIT,
                                                 reinterpret_cast<sockaddr *>(&peer), &peerLength);
                    if (length < 0)
                        break;
                    controlReadyDelayMs = std::max(controlReadyDelayMs, static_cast<uint64_t>(
                        std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - readyAt).count()));
                    if (i < controlEnd)
                    {
                        const int fd = descriptors[i].fd;
                        const auto size = static_cast<size_t>(length);
                        if (HandleControlEntry(fd, peer, buffer.data(), size))
                            continue;
                        if ((ordinaryControls.empty() || ordinaryControls.count(AdmissionPort(fd))) &&
                            (fd != pingFd || !HandleProbe(fd, peer, buffer.data(), size)))
                            Control(fd, peer, buffer.data(), static_cast<size_t>(length));
                    }
                    else
                    {
                        Bytes outer;
                        if (Unseal(envelope, buffer.data(), static_cast<size_t>(length), outer))
                            TrySessionControl(descriptors[i].fd, peer, outer, pending[i - controlEnd].get());
                        if (pending[i - controlEnd]->bound)
                            break;
                    }
                }
            }
        }
        if (descriptors[udpEnd].revents & POLLIN)
            RunControlWork();
        if ((descriptors[0].revents & POLLIN) || !adminPending.empty())
            PollAdmin(descriptors[0].revents & POLLIN);
        PollSessionAdmin();
        if (dnsReconcilePending && Clock::now() >= nextDnsReconcile && SubmitAdmin([this] { ReconcileDns(); }))
            nextDnsReconcile = Clock::now() + std::chrono::seconds(30);
        if (Clock::now() >= nextMaintenance)
        {
            const auto started = Clock::now();
            Maintain();
            maintenanceDurationMs = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                Clock::now() - started).count());
        }
    }
    StopAdminWorker();
    dataRunning = false;
    if (dataWorker.joinable())
        dataWorker.join();
}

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
