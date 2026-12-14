#include "ClientStore.h"
#include <cstring>
#include <limits>
#include <sqlite3.h>
#include <sys/stat.h>
#include <unistd.h>

namespace miga::v2
{
namespace
{
class Statement
{
  public:
    sqlite3_stmt *value = nullptr;
    Statement(sqlite3 *db, const char *sql)
    {
        if (sqlite3_prepare_v2(db, sql, -1, &value, nullptr) != SQLITE_OK)
            value = nullptr;
    }
    ~Statement()
    {
        sqlite3_finalize(value);
    }
};
class Lookup
{
  public:
    sqlite3_stmt *value;
    Lookup(sqlite3 *db, sqlite3_stmt *&cached, const char *sql) : value(cached)
    {
        if (!value && sqlite3_prepare_v2(db, sql, -1, &value, nullptr) == SQLITE_OK)
            cached = value;
    }
    ~Lookup()
    {
        if (!value) return;
        sqlite3_reset(value);
        sqlite3_clear_bindings(value);
    }
};
class Transaction
{
  public:
    explicit Transaction(sqlite3 *db) : db_(db) {}
    ~Transaction()
    {
        if (!sqlite3_get_autocommit(db_))
            sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr);
    }

  private:
    sqlite3 *db_;
};

bool EnsureColumn(sqlite3 *db, const char *lookup, const char *alter)
{
    int status;
    {
        Statement query(db, lookup);
        if (!query.value)
            return false;
        status = sqlite3_step(query.value);
    }
    return status == SQLITE_ROW ||
           (status == SQLITE_DONE && sqlite3_exec(db, alter, nullptr, nullptr, nullptr) == SQLITE_OK);
}

bool Bind(sqlite3_stmt *statement, int index, const ClientId &value)
{
    return sqlite3_bind_blob(statement, index, value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT) ==
           SQLITE_OK;
}
bool BindText(sqlite3_stmt *statement, int index, std::string_view value)
{
    return sqlite3_bind_text(statement, index, value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT) ==
           SQLITE_OK;
}

std::optional<ClientRole> ReadRole(sqlite3_stmt *statement, int column)
{
    const auto *value = reinterpret_cast<const char *>(sqlite3_column_text(statement, column));
    if (!value)
        return std::nullopt;
    return ParseClientRole(std::string_view(value, sqlite3_column_bytes(statement, column)));
}

bool ValidName(const std::string &name)
{
    return !name.empty() && name.size() <= 256 && name.find('\0') == std::string::npos;
}

bool Read(sqlite3_stmt *statement, ClientRecord &record)
{
    if (sqlite3_column_bytes(statement, 0) != 16 || sqlite3_column_bytes(statement, 1) != 32)
        return false;
    std::memcpy(record.id.data(), sqlite3_column_blob(statement, 0), 16);
    std::memcpy(record.secret.data(), sqlite3_column_blob(statement, 1), 32);
    const auto *name = sqlite3_column_text(statement, 2);
    if (!name)
        return false;
    record.name.assign(reinterpret_cast<const char *>(name), static_cast<size_t>(sqlite3_column_bytes(statement, 2)));
    const auto limit = sqlite3_column_int64(statement, 3);
    if (limit < 0 || limit > std::numeric_limits<uint32_t>::max())
        return false;
    record.maxConnections = static_cast<uint32_t>(limit);
    record.revoked = sqlite3_column_int(statement, 4) != 0;
    const auto role = ReadRole(statement, 5);
    if (!role)
        return false;
    record.role = *role;
    return true;
}

bool ReadClient(sqlite3_stmt *statement, ClientRecord &record)
{
    if (!Read(statement, record))
        return false;
    record.revision = static_cast<uint64_t>(sqlite3_column_int64(statement, 6));
    record.nameRevision = static_cast<uint64_t>(sqlite3_column_int64(statement, 7));
    record.limitRevision = static_cast<uint64_t>(sqlite3_column_int64(statement, 8));
    record.roleRevision = static_cast<uint64_t>(sqlite3_column_int64(statement, 9));
    return true;
}
}

const char *ClientRoleName(ClientRole role)
{
    return role == ClientRole::Admin ? "admin" : "user";
}

std::optional<ClientRole> ParseClientRole(std::string_view value)
{
    if (value == "user")
        return ClientRole::User;
    if (value == "admin")
        return ClientRole::Admin;
    return std::nullopt;
}

ClientStore::~ClientStore()
{
    sqlite3_finalize(getClient_);
    sqlite3_finalize(revoked_);
    if (db_)
        sqlite3_close(db_);
}

bool ClientStore::Execute(const char *sql)
{
    return sqlite3_exec(db_, sql, nullptr, nullptr, nullptr) == SQLITE_OK;
}

bool ClientStore::Open(const std::string &path)
{
    if (db_)
        return false;
    struct stat existing{};
    if (lstat(path.c_str(), &existing) == 0 && (!S_ISREG(existing.st_mode) || (existing.st_mode & 0077) != 0))
        return false;
    const auto oldMask = umask(0077);
    const int result = sqlite3_open_v2(path.c_str(), &db_,
                                       SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nullptr);
    umask(oldMask);
    if (result != SQLITE_OK || chmod(path.c_str(), 0600) != 0)
        return false;
    sqlite3_busy_timeout(db_, 5000);
    if (!Execute("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; BEGIN IMMEDIATE;"))
        return false;
    Transaction transaction(db_);
    if (!Execute(
                 "CREATE TABLE IF NOT EXISTS clients(id BLOB PRIMARY KEY CHECK(length(id)=16),secret BLOB NOT NULL "
                 "CHECK(length(secret)=32),name TEXT NOT NULL,max_connections INTEGER NOT NULL "
                 "CHECK(max_connections>=0),revoked INTEGER NOT NULL DEFAULT 0);"
                 "CREATE TABLE IF NOT EXISTS client_issuances(server_key TEXT NOT NULL,request TEXT NOT NULL,"
                 "client BLOB NOT NULL UNIQUE REFERENCES clients(id),name TEXT NOT NULL,lim INTEGER NOT NULL,"
                 "host TEXT NOT NULL,first_port INTEGER NOT NULL,last_port INTEGER NOT NULL,PRIMARY KEY(server_key,request));"
                 "CREATE TABLE IF NOT EXISTS session_admin_mutations(initiator BLOB NOT NULL REFERENCES clients(id),"
                 "operation BLOB NOT NULL CHECK(length(operation)=16),fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32),"
                 "slot INTEGER NOT NULL CHECK(slot BETWEEN 1 AND 65536),PRIMARY KEY(initiator,slot),"
                 "UNIQUE(initiator,operation)) WITHOUT ROWID;"
                 "CREATE TABLE IF NOT EXISTS ssh_admin_mutations("
                 "operation BLOB NOT NULL UNIQUE CHECK(length(operation)=16),"
                 "fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32),"
                 "slot INTEGER PRIMARY KEY CHECK(slot BETWEEN 1 AND 65536));"
                 "CREATE TRIGGER IF NOT EXISTS clear_revoked_admin_mutations AFTER UPDATE OF revoked ON clients "
                 "WHEN NEW.revoked<>0 BEGIN DELETE FROM session_admin_mutations WHERE initiator=NEW.id; END;"
                 "CREATE TABLE IF NOT EXISTS requests(client BLOB NOT NULL,request BLOB NOT NULL,fingerprint BLOB NOT "
                 "NULL,address INTEGER NOT NULL,port INTEGER NOT NULL,accepted INTEGER NOT NULL,PRIMARY "
                 "KEY(client,request));"
                 "CREATE INDEX IF NOT EXISTS requests_age ON requests(accepted);"
                 "CREATE TABLE IF NOT EXISTS clock(id INTEGER PRIMARY KEY CHECK(id=1),high_water INTEGER NOT NULL);"
                 "CREATE TABLE IF NOT EXISTS service_clock(id INTEGER PRIMARY KEY CHECK(id=1),"
                 "boot TEXT NOT NULL,base INTEGER NOT NULL,tick INTEGER NOT NULL);"
                 "CREATE TABLE IF NOT EXISTS addresses(value INTEGER PRIMARY KEY);"
                 "CREATE TABLE IF NOT EXISTS ports(value INTEGER PRIMARY KEY);") ||
        !EnsureColumn(db_, "SELECT 1 FROM pragma_table_info('clients') WHERE name='role'",
                      "ALTER TABLE clients ADD COLUMN role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin'))") ||
        !EnsureColumn(db_, "SELECT 1 FROM pragma_table_info('clients') WHERE name='revision'",
                      "ALTER TABLE clients ADD COLUMN revision INTEGER NOT NULL DEFAULT 0") ||
        !EnsureColumn(db_, "SELECT 1 FROM pragma_table_info('clients') WHERE name='name_revision'",
                      "ALTER TABLE clients ADD COLUMN name_revision INTEGER NOT NULL DEFAULT 0;"
                      "UPDATE clients SET name_revision=revision") ||
        !EnsureColumn(db_, "SELECT 1 FROM pragma_table_info('clients') WHERE name='limit_revision'",
                      "ALTER TABLE clients ADD COLUMN limit_revision INTEGER NOT NULL DEFAULT 0;"
                      "UPDATE clients SET limit_revision=revision") ||
        !EnsureColumn(db_, "SELECT 1 FROM pragma_table_info('clients') WHERE name='role_revision'",
                      "ALTER TABLE clients ADD COLUMN role_revision INTEGER NOT NULL DEFAULT 0;"
                      "UPDATE clients SET role_revision=revision") ||
        !EnsureColumn(db_, "SELECT 1 FROM pragma_table_info('client_issuances') WHERE name='role'",
                      "ALTER TABLE client_issuances ADD COLUMN role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin'))") ||
        !Execute("COMMIT"))
        return false;
    Statement clock(db_, "SELECT high_water FROM clock WHERE id=1");
    if (!clock.value)
        return false;
    const auto status = sqlite3_step(clock.value);
    if (status == SQLITE_ROW)
        lastWall_ = sqlite3_column_int64(clock.value, 0);
    return status == SQLITE_ROW || status == SQLITE_DONE;
}

bool ClientStore::OpenAdminConnection(ClientStore &peer)
{
    if (!db_ || peer.db_ || !Execute("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;"))
        return false;
    {
        Statement mode(db_, "PRAGMA journal_mode");
        if (!mode.value || sqlite3_step(mode.value) != SQLITE_ROW)
            return false;
        const auto *current = reinterpret_cast<const char *>(sqlite3_column_text(mode.value, 0));
        if (!current || std::strcmp(current, "wal") != 0)
            return false;
    }
    const auto *path = sqlite3_db_filename(db_, "main");
    if (!path || sqlite3_open_v2(path, &peer.db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nullptr) != SQLITE_OK)
        return false;
    sqlite3_busy_timeout(peer.db_, 5000);
    if (!peer.Execute("PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;"))
        return false;
    sqlite3_busy_timeout(db_, 0);
    return true;
}

void ClientStore::RestoreControlTimeout()
{
    if (db_)
        sqlite3_busy_timeout(db_, 5000);
}

void ClientStore::Checkpoint()
{
    sqlite3_wal_checkpoint_v2(db_, nullptr, SQLITE_CHECKPOINT_PASSIVE, nullptr, nullptr);
}

bool ClientStore::LoadServiceClock(std::string &boot, int64_t &base, int64_t &tick)
{
    Statement query(db_, "SELECT boot,base,tick FROM service_clock WHERE id=1");
    if (!query.value) return false;
    const auto result = sqlite3_step(query.value);
    if (result == SQLITE_DONE) {
        boot.clear();
        base = tick = 0;
        return true;
    }
    if (result != SQLITE_ROW) return false;
    const auto *value = reinterpret_cast<const char *>(sqlite3_column_text(query.value, 0));
    if (!value || sqlite3_column_bytes(query.value, 0) != 36) return false;
    boot.assign(value, 36);
    base = sqlite3_column_int64(query.value, 1);
    tick = sqlite3_column_int64(query.value, 2);
    return base >= 86400 && tick >= 0;
}

bool ClientStore::SaveServiceClock(const std::string &boot, int64_t base, int64_t tick)
{
    Statement query(db_, "INSERT INTO service_clock(id,boot,base,tick) VALUES(1,?,?,?) "
                         "ON CONFLICT(id) DO UPDATE SET boot=excluded.boot,base=excluded.base,tick=excluded.tick");
    return query.value && sqlite3_bind_text(query.value, 1, boot.c_str(), 36, SQLITE_TRANSIENT) == SQLITE_OK &&
           sqlite3_bind_int64(query.value, 2, base) == SQLITE_OK && sqlite3_bind_int64(query.value, 3, tick) == SQLITE_OK &&
           sqlite3_step(query.value) == SQLITE_DONE;
}

bool ClientStore::Add(const ClientRecord &record)
{
    if (!ValidName(record.name))
        return false;
    Statement query(db_, "INSERT INTO clients(id,secret,name,max_connections,revoked,role) VALUES(?,?,?,?,0,?)");
    return query.value && Bind(query.value, 1, record.id) &&
           sqlite3_bind_blob(query.value, 2, record.secret.data(), 32, SQLITE_TRANSIENT) == SQLITE_OK &&
           BindText(query.value, 3, record.name) && sqlite3_bind_int64(query.value, 4, record.maxConnections) == SQLITE_OK &&
           BindText(query.value, 5, ClientRoleName(record.role)) &&
           sqlite3_step(query.value) == SQLITE_DONE;
}

std::string ClientStore::AddOnce(const std::string &request, const std::string &serverKey, ClientRecord &record,
                                 std::string &host, uint16_t &firstPort, uint16_t &lastPort, const IssuanceFits &fits)
{
    if (request.size() != 32 || request.find_first_not_of("0123456789abcdef") != std::string::npos)
        return "invalid_request_id";
    if (!Execute("BEGIN IMMEDIATE"))
        return "database_unavailable";
    Transaction transaction(db_);
    Statement get(db_, "SELECT c.id,c.secret,c.name,c.max_connections,c.revoked,c.role,"
                       "i.name,i.lim,i.host,i.first_port,i.last_port,i.role FROM client_issuances i "
                       "JOIN clients c ON c.id=i.client WHERE i.server_key=? AND i.request=?");
    if (!get.value || !BindText(get.value, 1, serverKey) || !BindText(get.value, 2, request))
        return "database_unavailable";
    const int status = sqlite3_step(get.value);
    if (status == SQLITE_ROW)
    {
        const auto *name = reinterpret_cast<const char *>(sqlite3_column_text(get.value, 6));
        const auto *address = reinterpret_cast<const char *>(sqlite3_column_text(get.value, 8));
        const auto role = ReadRole(get.value, 11);
        if (!name || !address || !role) return "database_unavailable";
        if (record.name != name || record.maxConnections != sqlite3_column_int64(get.value, 7) || record.role != *role)
            return "request_conflict";
        if (!Read(get.value, record)) return "database_unavailable";
        if (record.revoked) return "client_revoked";
        host = address;
        firstPort = static_cast<uint16_t>(sqlite3_column_int(get.value, 9));
        lastPort = static_cast<uint16_t>(sqlite3_column_int(get.value, 10));
        if (fits && !fits(record, host, firstPort, lastPort)) return "response_too_large";
        sqlite3_reset(get.value);
    }
    else if (status == SQLITE_DONE)
    {
        if (fits && !fits(record, host, firstPort, lastPort)) return "response_too_large";
        if (!Add(record)) return "client_add_failed";
        Statement put(db_, "INSERT INTO client_issuances(server_key,request,client,name,lim,host,first_port,last_port,role)"
                           " VALUES(?,?,?,?,?,?,?,?,?)");
        if (!put.value || !BindText(put.value, 1, serverKey) || !BindText(put.value, 2, request) ||
            !Bind(put.value, 3, record.id) || !BindText(put.value, 4, record.name) ||
            sqlite3_bind_int64(put.value, 5, record.maxConnections) != SQLITE_OK || !BindText(put.value, 6, host) ||
            sqlite3_bind_int(put.value, 7, firstPort) != SQLITE_OK || sqlite3_bind_int(put.value, 8, lastPort) != SQLITE_OK ||
            !BindText(put.value, 9, ClientRoleName(record.role)) ||
            sqlite3_step(put.value) != SQLITE_DONE) return "database_unavailable";
    }
    else return "database_unavailable";
    return Execute("COMMIT") ? "" : "database_unavailable";
}

bool ClientStore::ReadAdminMutation(const ClientId *initiator, const ClientId &operation,
                                    std::optional<AccessSecret> &fingerprint)
{
    if (!db_)
        return false;
    Statement lookup(db_, initiator ?
        "SELECT fingerprint FROM session_admin_mutations WHERE operation=?1 AND initiator=?2" :
        "SELECT fingerprint FROM ssh_admin_mutations WHERE operation=?1");
    if (!lookup.value || !Bind(lookup.value, 1, operation) || (initiator && !Bind(lookup.value, 2, *initiator)))
        return false;
    const auto status = sqlite3_step(lookup.value);
    if (status == SQLITE_DONE)
    {
        fingerprint.reset();
        return true;
    }
    if (status != SQLITE_ROW)
        return false;
    const auto *stored = sqlite3_column_blob(lookup.value, 0);
    if (!stored || sqlite3_column_bytes(lookup.value, 0) != static_cast<int>(AccessSecret{}.size()))
        return false;
    std::memcpy(fingerprint.emplace().data(), stored, AccessSecret{}.size());
    return true;
}

std::optional<bool> ClientStore::HasAdminMutation(const ClientId &initiator, const ClientId &operation)
{
    std::optional<AccessSecret> fingerprint;
    if (!ReadAdminMutation(&initiator, operation, fingerprint))
        return std::nullopt;
    return fingerprint.has_value();
}

AdminMutationClaim ClientStore::ClaimAdminMutation(const ClientId &initiator, const ClientId &operation,
                                                   const AccessSecret &fingerprint)
{
    return ClaimAdminMutation(&initiator, operation, fingerprint);
}

AdminMutationClaim ClientStore::ClaimLocalAdminMutation(const ClientId &operation, const AccessSecret &fingerprint)
{
    return ClaimAdminMutation(nullptr, operation, fingerprint);
}

std::optional<bool> ClientStore::HasLocalAdminMutation(const ClientId &operation)
{
    std::optional<AccessSecret> fingerprint;
    if (!ReadAdminMutation(nullptr, operation, fingerprint))
        return std::nullopt;
    return fingerprint.has_value();
}

AdminMutationClaim ClientStore::ClaimAdminMutation(const ClientId *initiator, const ClientId &operation,
                                                   const AccessSecret &fingerprint)
{
    if (!Execute("BEGIN IMMEDIATE"))
        return AdminMutationClaim::Unavailable;
    Transaction transaction(db_);
    if (initiator && !IsActiveAdmin(*initiator))
        return AdminMutationClaim::Unavailable;
    std::optional<AccessSecret> previous;
    if (!ReadAdminMutation(initiator, operation, previous))
        return AdminMutationClaim::Unavailable;
    if (previous)
        return *previous == fingerprint ? AdminMutationClaim::Existing : AdminMutationClaim::Conflict;
    int slot = 1;
    {
        Statement last(db_, initiator ?
            "SELECT slot FROM session_admin_mutations WHERE initiator=? ORDER BY slot DESC LIMIT 1" :
            "SELECT slot FROM ssh_admin_mutations ORDER BY slot DESC LIMIT 1");
        if (!last.value || (initiator && !Bind(last.value, 1, *initiator)))
            return AdminMutationClaim::Unavailable;
        const auto status = sqlite3_step(last.value);
        if (status == SQLITE_ROW)
            slot = sqlite3_column_int(last.value, 0) + 1;
        else if (status != SQLITE_DONE)
            return AdminMutationClaim::Unavailable;
    }
    if (slot > 65536)
        return AdminMutationClaim::Full;
    Statement insert(db_, initiator ?
        "INSERT INTO session_admin_mutations(operation,fingerprint,slot,initiator) VALUES(?1,?2,?3,?4)" :
        "INSERT INTO ssh_admin_mutations(operation,fingerprint,slot) VALUES(?1,?2,?3)");
    if (!insert.value || !Bind(insert.value, 1, operation) ||
        sqlite3_bind_blob(insert.value, 2, fingerprint.data(), static_cast<int>(fingerprint.size()), SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int(insert.value, 3, slot) != SQLITE_OK || (initiator && !Bind(insert.value, 4, *initiator)) ||
        sqlite3_step(insert.value) != SQLITE_DONE ||
        !Execute("COMMIT"))
        return AdminMutationClaim::Unavailable;
    return AdminMutationClaim::New;
}

bool ClientStore::Get(const ClientId &id, ClientRecord &record)
{
    std::lock_guard lock(lookupMutex_);
    Lookup query(db_, getClient_, "SELECT id,secret,name,max_connections,revoked,role,revision,name_revision,limit_revision,"
                                  "role_revision FROM clients WHERE id=?");
    return query.value && Bind(query.value, 1, id) && sqlite3_step(query.value) == SQLITE_ROW &&
           ReadClient(query.value, record);
}
bool ClientStore::IsRevoked(const ClientId &id, bool &revoked)
{
    std::lock_guard lock(lookupMutex_);
    Lookup query(db_, revoked_, "SELECT revoked FROM clients WHERE id=?");
    if (!query.value || !Bind(query.value, 1, id))
        return false;
    const int status = sqlite3_step(query.value);
    if (status == SQLITE_DONE)
    {
        revoked = true;
        return true;
    }
    if (status != SQLITE_ROW)
        return false;
    revoked = sqlite3_column_int(query.value, 0) != 0;
    return true;
}

bool ClientStore::IsActiveAdmin(const ClientId &id)
{
    return ReadActiveAdmin(id).value_or(false);
}

std::optional<bool> ClientStore::ReadActiveAdmin(const ClientId &id)
{
    Statement query(db_, "SELECT 1 FROM clients WHERE id=? AND revoked=0 AND role='admin'");
    if (!query.value || !Bind(query.value, 1, id))
        return std::nullopt;
    const int result = sqlite3_step(query.value);
    if (result != SQLITE_ROW && result != SQLITE_DONE)
        return std::nullopt;
    return result == SQLITE_ROW;
}

bool ClientStore::List(std::vector<ClientRecord> &records)
{
    records.clear();
    Statement query(db_, "SELECT id,secret,name,max_connections,revoked,role,revision,name_revision,limit_revision,"
                         "role_revision FROM clients ORDER BY name,id");
    if (!query.value)
        return false;
    int status;
    while ((status = sqlite3_step(query.value)) == SQLITE_ROW)
    {
        ClientRecord record;
        if (!ReadClient(query.value, record))
            return false;
        records.push_back(std::move(record));
    }
    return status == SQLITE_DONE;
}

bool ClientStore::ListActive(const ClientId *after, int limit, std::vector<ClientRecord> &records)
{
    records.clear();
    Statement query(db_, after
        ? "SELECT id,secret,name,max_connections,revoked,role,revision,name_revision,limit_revision,role_revision "
          "FROM clients WHERE revoked=0 AND id>?2 ORDER BY id LIMIT ?1"
        : "SELECT id,secret,name,max_connections,revoked,role,revision,name_revision,limit_revision,role_revision "
          "FROM clients WHERE revoked=0 ORDER BY id LIMIT ?1");
    if (!query.value || sqlite3_bind_int(query.value, 1, limit) != SQLITE_OK || (after && !Bind(query.value, 2, *after)))
        return false;
    int status;
    while ((status = sqlite3_step(query.value)) == SQLITE_ROW)
    {
        ClientRecord record;
        if (!ReadClient(query.value, record))
            return false;
        records.push_back(std::move(record));
    }
    return status == SQLITE_DONE;
}

bool ClientStore::Update(const ClientId &id, const std::optional<std::string> &name,
                         std::optional<uint32_t> maxConnections, std::optional<ClientRole> role,
                         std::optional<uint64_t> revision)
{
    if ((!name && !maxConnections && !role) || (name && !ValidName(*name)))
        return false;
    Statement query(db_, "UPDATE clients SET name=COALESCE(?1,name),max_connections=COALESCE(?2,max_connections),"
                         "role=COALESCE(?3,role),revision=revision+1,"
                         "name_revision=CASE WHEN ?1 IS NULL THEN name_revision ELSE revision+1 END,"
                         "limit_revision=CASE WHEN ?2 IS NULL THEN limit_revision ELSE revision+1 END,"
                         "role_revision=CASE WHEN ?3 IS NULL THEN role_revision ELSE revision+1 END "
                         "WHERE id=?4 AND revoked=0 AND (?5 IS NULL OR (?5<=revision AND "
                         "(?1 IS NULL OR name_revision<=?5) AND (?2 IS NULL OR limit_revision<=?5) "
                         "AND (?3 IS NULL OR role_revision<=?5)))");
    return query.value &&
           (!name || BindText(query.value, 1, *name)) &&
           (!maxConnections || sqlite3_bind_int64(query.value, 2, *maxConnections) == SQLITE_OK) &&
           (!role || BindText(query.value, 3, ClientRoleName(*role))) && Bind(query.value, 4, id) &&
           (!revision || sqlite3_bind_int64(query.value, 5, static_cast<sqlite3_int64>(*revision)) == SQLITE_OK) &&
           sqlite3_step(query.value) == SQLITE_DONE && sqlite3_changes(db_) == 1;
}

bool ClientStore::Revoke(const ClientId &id, std::optional<uint64_t> revision)
{
    Statement query(db_, "UPDATE clients SET revoked=1,revision=revision+1 WHERE id=? AND (?2 IS NULL OR revision=?2)");
    return query.value && Bind(query.value, 1, id) &&
           (!revision || sqlite3_bind_int64(query.value, 2, static_cast<sqlite3_int64>(*revision)) == SQLITE_OK) &&
           sqlite3_step(query.value) == SQLITE_DONE &&
           sqlite3_changes(db_) == 1;
}

bool ClientStore::Purge(int64_t now)
{
    if (now < lastWall_)
        return false;
    Statement query(db_, "DELETE FROM requests WHERE accepted<?");
    return query.value && sqlite3_bind_int64(query.value, 1, now - 600) == SQLITE_OK &&
           sqlite3_step(query.value) == SQLITE_DONE;
}

Admission ClientStore::Admit(const ClientId &client, const ClientId &request, const std::vector<uint8_t> &fingerprint,
                             uint32_t address, uint16_t port, int64_t requestTime, int64_t now, uint32_t maxSessions)
{
    if (!db_ || maxSessions == 0 || fingerprint.size() != 32)
        return Admission::Unavailable;
    if (now < lastWall_ || requestTime < now - 120 || requestTime > now + 120)
        return Admission::Rejected;
    if (!Execute("BEGIN IMMEDIATE"))
        return Admission::Unavailable;
    auto finish = [&](Admission result, bool commit) {
        if (!Execute(commit ? "COMMIT" : "ROLLBACK"))
            return Admission::Unavailable;
        return result;
    };
    ClientRecord record;
    if (!Get(client, record) || record.revoked)
        return finish(Admission::Rejected, false);
    Statement known(db_, "SELECT fingerprint,address,port,accepted FROM requests WHERE client=? AND request=?");
    if (!known.value || !Bind(known.value, 1, client) || !Bind(known.value, 2, request))
        return finish(Admission::Unavailable, false);
    const int status = sqlite3_step(known.value);
    if (status == SQLITE_ROW)
    {
        const bool same = sqlite3_column_bytes(known.value, 0) == 32 &&
                          std::memcmp(sqlite3_column_blob(known.value, 0), fingerprint.data(), 32) == 0 &&
                          sqlite3_column_int64(known.value, 1) == address &&
                          sqlite3_column_int(known.value, 2) == port &&
                          sqlite3_column_int64(known.value, 3) >= now - 600;
        return finish(same ? Admission::Duplicate : Admission::Rejected, false);
    }
    if (status != SQLITE_DONE || !Purge(now))
        return finish(Admission::Unavailable, false);
    Statement count(db_, "SELECT COUNT(*) FROM requests");
    if (!count.value || sqlite3_step(count.value) != SQLITE_ROW ||
        sqlite3_column_int64(count.value, 0) >= static_cast<int64_t>(maxSessions) * 1024)
        return finish(Admission::Unavailable, false);
    Statement insert(db_, "INSERT INTO requests(client,request,fingerprint,address,port,accepted) VALUES(?,?,?,?,?,?)");
    if (!insert.value || !Bind(insert.value, 1, client) || !Bind(insert.value, 2, request) ||
        sqlite3_bind_blob(insert.value, 3, fingerprint.data(), 32, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(insert.value, 4, address) != SQLITE_OK ||
        sqlite3_bind_int(insert.value, 5, port) != SQLITE_OK || sqlite3_bind_int64(insert.value, 6, now) != SQLITE_OK ||
        sqlite3_step(insert.value) != SQLITE_DONE)
        return finish(Admission::Unavailable, false);
    Statement clock(db_, "INSERT INTO clock(id,high_water) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET "
                         "high_water=MAX(high_water,excluded.high_water)");
    if (!clock.value || sqlite3_bind_int64(clock.value, 1, now) != SQLITE_OK ||
        sqlite3_step(clock.value) != SQLITE_DONE)
        return finish(Admission::Unavailable, false);
    const auto result = finish(Admission::Accepted, true);
    if (result == Admission::Accepted)
        lastWall_ = now;
    return result;
}

bool ClientStore::ReserveAddress(uint32_t address)
{
    Statement query(db_, "INSERT INTO addresses(value) VALUES(?)");
    return query.value && sqlite3_bind_int64(query.value, 1, address) == SQLITE_OK &&
           sqlite3_step(query.value) == SQLITE_DONE;
}
bool ClientStore::ReleaseAddress(uint32_t address)
{
    Statement query(db_, "DELETE FROM addresses WHERE value=?");
    return query.value && sqlite3_bind_int64(query.value, 1, address) == SQLITE_OK &&
           sqlite3_step(query.value) == SQLITE_DONE;
}
bool ClientStore::ReservedAddresses(std::vector<uint32_t> &addresses)
{
    addresses.clear();
    Statement query(db_, "SELECT value FROM addresses");
    if (!query.value)
        return false;
    int status;
    while ((status = sqlite3_step(query.value)) == SQLITE_ROW)
        addresses.push_back(static_cast<uint32_t>(sqlite3_column_int64(query.value, 0)));
    return status == SQLITE_DONE;
}
PortReservation ClientStore::ReservePort(uint16_t port)
{
    if (!db_)
        return PortReservation::Unavailable;
    Statement query(db_, "INSERT INTO ports(value) VALUES(?) ON CONFLICT(value) DO NOTHING");
    int result = query.value ? sqlite3_bind_int(query.value, 1, port) : sqlite3_errcode(db_);
    if (query.value && result == SQLITE_OK)
        result = sqlite3_step(query.value);
    if (result == SQLITE_DONE)
        return sqlite3_changes(db_) == 1 ? PortReservation::Reserved : PortReservation::Occupied;
    const int primary = result & 0xff;
    return primary == SQLITE_BUSY || primary == SQLITE_LOCKED ? PortReservation::Busy : PortReservation::Unavailable;
}
bool ClientStore::ReleasePort(uint16_t port)
{
    Statement query(db_, "DELETE FROM ports WHERE value=?");
    return query.value && sqlite3_bind_int(query.value, 1, port) == SQLITE_OK &&
           sqlite3_step(query.value) == SQLITE_DONE;
}
bool ClientStore::ReservedPorts(std::vector<uint16_t> &ports)
{
    ports.clear();
    Statement query(db_, "SELECT value FROM ports");
    if (!query.value)
        return false;
    int status;
    while ((status = sqlite3_step(query.value)) == SQLITE_ROW)
        ports.push_back(static_cast<uint16_t>(sqlite3_column_int(query.value, 0)));
    return status == SQLITE_DONE;
}

}
