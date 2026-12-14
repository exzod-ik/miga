#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

struct sqlite3;
struct sqlite3_stmt;

namespace miga::v2
{

using ClientId = std::array<uint8_t, 16>;
using AccessSecret = std::array<uint8_t, 32>;

enum class ClientRole
{
    User,
    Admin
};

const char *ClientRoleName(ClientRole role);
std::optional<ClientRole> ParseClientRole(std::string_view value);

struct ClientRecord
{
    ClientId id{};
    AccessSecret secret{};
    std::string name;
    uint32_t maxConnections = 1;
    bool revoked = false;
    ClientRole role = ClientRole::User;
    uint64_t revision = 0;
    uint64_t nameRevision = 0, limitRevision = 0, roleRevision = 0;
};

enum class AdminMutationClaim
{
    New,
    Existing,
    Conflict,
    Full,
    Unavailable
};

enum class Admission
{
    Accepted,
    Duplicate,
    Rejected,
    Unavailable
};

enum class PortReservation
{
    Reserved,
    Occupied,
    Busy,
    Unavailable
};

class ClientStore
{
  public:
    ClientStore() = default;
    ~ClientStore();
    ClientStore(const ClientStore &) = delete;
    ClientStore &operator=(const ClientStore &) = delete;
    bool Open(const std::string &path);
    bool OpenAdminConnection(ClientStore &peer);
    void RestoreControlTimeout();
    void Checkpoint();
    bool Add(const ClientRecord &record);
    using IssuanceFits = std::function<bool(const ClientRecord &, const std::string &, uint16_t, uint16_t)>;
    std::string AddOnce(const std::string &request, const std::string &serverKey, ClientRecord &record,
                        std::string &host, uint16_t &firstPort, uint16_t &lastPort, const IssuanceFits &fits = {});
    AdminMutationClaim ClaimAdminMutation(const ClientId &initiator, const ClientId &operation,
                                         const AccessSecret &fingerprint);
    std::optional<bool> HasAdminMutation(const ClientId &initiator, const ClientId &operation);
    AdminMutationClaim ClaimLocalAdminMutation(const ClientId &operation, const AccessSecret &fingerprint);
    std::optional<bool> HasLocalAdminMutation(const ClientId &operation);
    bool Get(const ClientId &id, ClientRecord &record);
    bool IsRevoked(const ClientId &id, bool &revoked);
    bool IsActiveAdmin(const ClientId &id);
    std::optional<bool> ReadActiveAdmin(const ClientId &id);
    bool List(std::vector<ClientRecord> &records);
    bool ListActive(const ClientId *after, int limit, std::vector<ClientRecord> &records);
    bool Update(const ClientId &id, const std::optional<std::string> &name, std::optional<uint32_t> maxConnections,
                std::optional<ClientRole> role = std::nullopt, std::optional<uint64_t> revision = std::nullopt);
    bool Revoke(const ClientId &id, std::optional<uint64_t> revision = std::nullopt);
    Admission Admit(const ClientId &client, const ClientId &request, const std::vector<uint8_t> &fingerprint,
                    uint32_t address, uint16_t port, int64_t requestTime, int64_t now, uint32_t maxSessions);
    bool Purge(int64_t now);
    bool LoadServiceClock(std::string &boot, int64_t &base, int64_t &tick);
    bool SaveServiceClock(const std::string &boot, int64_t base, int64_t tick);
    bool ReserveAddress(uint32_t address);
    bool ReleaseAddress(uint32_t address);
    bool ReservedAddresses(std::vector<uint32_t> &addresses);
    PortReservation ReservePort(uint16_t port);
    bool ReleasePort(uint16_t port);
    bool ReservedPorts(std::vector<uint16_t> &ports);

  private:
    sqlite3 *db_ = nullptr;
    std::mutex lookupMutex_;
    sqlite3_stmt *getClient_ = nullptr;
    sqlite3_stmt *revoked_ = nullptr;
    int64_t lastWall_ = 0;
    bool Execute(const char *sql);
    AdminMutationClaim ClaimAdminMutation(const ClientId *initiator, const ClientId &operation,
                                         const AccessSecret &fingerprint);
    bool ReadAdminMutation(const ClientId *initiator, const ClientId &operation,
                           std::optional<AccessSecret> &fingerprint);
};

}
