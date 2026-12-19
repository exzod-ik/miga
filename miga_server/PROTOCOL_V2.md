# Linux protocol v2 runtime

## Protocol selection

[ConfiguredProtocol](src/ServerProtocol.cpp) reads the server configuration. [SelectProtocol](include/ServerProtocol.h) requires an integer `protocol` matching exactly one registered provider. MIGA 1.4.0 registers `2` for `V2Server`. One server instance runs one family. The client strings `"2.0"` and `"2.1"` are invalid server selectors. Negotiation takes place inside v2.

The same selection applies to startup, administrative commands and control-port signatures. If a provider omits an optional handler, that operation fails. [TunDevice](include/TunDevice.h) owns the TUN descriptor. [RunDatagramLoop](include/DatagramLoop.h) polls TUN and UDP sockets from a snapshot and calls the selected implementation's packet handlers. V2 retains session admission, keys, virtual address ownership and packet validation.

## V2 configuration

The v2 configuration contains `host`, `interface`, `virtual_subnet` (a persisted private /16), `control_ports` (default `[10000,15000]`), `max_sessions` (default 64), `dns_server`, `log_level`, and optional `diagnostics.port`. It contains no invitation secrets. The DNS NAT rules redirect tunneled UDP/53 to `dns_server` when configured. If it is empty, only packets addressed to RFC 1918 resolvers are redirected to `8.8.8.8`. Conntrack restores the original resolver address in replies. The identity file and SQLite database live in `state_directory` (default `/var/lib/miga`), with a 0700 directory and 0600 files. SQLite uses a rollback journal and full synchronous commits. Session keys exist only in memory.

The daemon also listens for availability probes on the first port of the configured `control_ports` range. A request is exactly 24 bytes (`MIGAPNG1` followed by a 16-byte nonce). The reply is the same length, with `MIGAPNG2` followed by the original nonce. The responder uses no session state and applies a global limit of 20 replies per second with a burst of 40. Normal control traffic on that port is enabled only when the daily schedule selects it, including the rotation overlap.

The control owner handles Noise, daily listeners, admission, resource allocation and expiry. A single administration worker handles commands, configuration writes and DNS updates from a bounded queue. Its SQLite connection uses WAL alongside the control owner's connection. The control owner handles session changes and sends session replies. The data worker reads an immutable snapshot of active sockets and virtual-address routes. It uses a reusable sixteen-datagram `recvmmsg` batch and reusable encryption buffers. It performs no SQLite lookup, Noise exchange, shell invocation or firewall operation. Retirement disables a socket and drains its in-flight operations before slow cleanup; shared ownership retains the descriptor until old snapshots release it.

Each bound socket accepts data only from its authenticated BIND endpoint. The decrypted IPv4 source must belong to that session. TUN responses select the session by destination virtual IPv4. Linux conntrack owns NAT; the MIGA DNS chain applies the configured UDP/53 DNAT and Linux restores the original resolver address in replies. Inner fragments retain their virtual address without reading a transport header in noninitial fragments. Oversized return packets use the shared standard IPv4 fragmentation/DF helper.

Protected READY/STATUS bodies contain accepted bound data/keepalive count and generation, each unsigned 64-bit big-endian. A successful BIND increments the generation and starts the new socket counter at zero. These counters are inside protected control messages and are never added to data packets. Lost READY can be recovered with STATUS. RESUME retains virtual addresses and conntrack, replaces keys and the work socket, and does not reserve an additional logical connection slot.

## IPv6

IPv6 forwarding is optional. The VPS needs working public IPv6, a default IPv6 route on the configured egress interface, `net.ipv6.conf.all.forwarding=1`, and IPv6 NAT support through `ip6tables`. The administrator must enable forwarding and ensure that the default route survives router advertisement changes. The service leaves host forwarding settings unchanged.

At startup MIGA adds a route to `fd53:4d49:4741::/96` through `tun_miga` and configures the IPv6 MIGA_V2_FORWARD and MIGA_V2_NAT chains. Only after successful setup does the server advertise [data revision 2.2](../PROTOCOL_V2_IMPLEMENTATION.md#ipv6-data-revision-22). IPv4 remains available when IPv6 setup is unavailable. The server checks the full virtual source prefix, session assignment and public destination in `2000::/3`. Return packets use the full virtual destination. The server clears IPv6 conntrack state before reusing an assignment. The DNS resolver setting still refers to IPv4 and can return both A and AAAA records.

## Resource bounds

- Configured active-session limit: 1–512; default 64. Reducing it preserves existing sessions.
- Pending work sockets: at most twice the configured session limit.
- All active, pending and quarantined session sockets together: at most 1024, independent of a later limit reduction.
- Each new session data socket requires an actual SO_RCVBUF of at least 8 MiB, checked with getsockopt. The request accounts for Linux doubling; SO_RCVBUFFORCE is used if normal limits prevent it. Failure refuses the session and logs errno. This permits about 512 MiB of queued receive memory at 64 active sessions, up to about 8 GiB at the hard socket limit including retained sockets; it is capacity, not upfront allocation. Control and newly restored quarantine sockets retain a small buffer. Shared receive buffers consume about 1 MiB.
- Virtual addresses: at most 16 per session and `16 × max_sessions` in total; existing allocations survive reductions.
- Accepted first-request history: at most `1024 × max_sessions`, retained for ten minutes in SQLite. Clock rollback below the persisted acceptance high-water mark rejects new handshakes until time catches up.
- Initial response cache: at most the same history limit. Per-session operation response cache: 1024 entries, retained for 120 seconds, longer than the complete 30-second retry interval. Retries preserve the original request ID, contents and protected counter.
- Source-IP rate buckets: 4096; invitation rate buckets: 65536. Idle buckets expire after ten minutes.
- Child network commands: `posix_spawnp`, five-second deadline, process-group termination/reaping on timeout and a thirty-second failure circuit breaker. Captured stdout is limited to 4 MiB. No user value is interpolated into a shell command.

Closed socket descriptors remain bound for two minutes. Their ports and reserved virtual addresses are persisted, so a daemon restart reconstructs quarantine rather than immediately reusing them. Address reuse requires verified-empty conntrack queries, a two-minute delay and a second verified cleanup. Failed cleanup retains quarantine. Resource exhaustion refuses new allocations and preserves active sessions.

Only the MIGA-owned UDP, FORWARD, NAT and DNS chains are reconciled on startup. Their hooks are removed and replaced without changing foreign rules or default policies. Closed control-range ports and quarantined work ports deliberately retain MIGA DROP protection when the daemon stops; the next startup reconciles this owned state. Removing the daemon does not itself remove these protective rules. Real firewall startup, removal and installer rollback require the separately authorized Linux integration check.

Datapath failures increment bounded atomic counters. The control owner emits at most one `runtime_io_error` warning per maintenance interval with UDP send/receive and TUN read/write counts and last errno values. Successful packets do not format INFO/WARNING messages. Diagnostic NIC/RX counters use the configured interface address; per-session socket counters are not aggregated by this interface snapshot.

## Administration

The running daemon exposes an owner-only Unix `SOCK_SEQPACKET` administrative socket and authenticates its peer with `SO_PEERCRED`. SSH operators use the CLI. Offline client changes use the same protected SQLite database. Administrative JSON output includes an invitation only for an explicit add operation.

```sh
miga-server client list --json
miga-server client list --page --json
miga-server client list --page --after CLIENT_ID --json
miga-server client add --name 'Example client' --limit 1 --json
miga-server client update --id CLIENT_ID --revision REVISION --name 'New name' --limit 0 --request-id REQUEST_ID
miga-server client disconnect --id CLIENT_ID
miga-server client revoke --id CLIENT_ID
miga-server settings get --json
miga-server settings set --revision REVISION --max-sessions 64 --request-id REQUEST_ID
miga-server settings set --revision REVISION --dns-server 192.0.2.53 --log-level warning --request-id REQUEST_ID
miga-server session list --json
miga-server session disconnect --id SESSION_ID --request-id REQUEST_ID
miga-server server status
miga-server server version
miga-server server network
miga-server server time
miga-server server sync_time --request-id REQUEST_ID
miga-server udp_probe prepare --request-id REQUEST_ID
```

The default list command returns a JSON array assembled from bounded admin socket pages. With `--page` it returns `clients` and `next`. Pass a non-null `next` as `--after` to continue. Results follow client ID order within the paged traversal.

Protocol 2.1 clients can manage invitations over the authenticated work tuple when READY advertises session administration. The data worker validates the peer, authenticates administrative records and hands them to a queue of at most 64 items. The control owner checks the bound socket and its generation. The administration worker checks the caller's current role before executing a command or returning a cached result. A client cannot revoke its own access, disconnect its own sessions or edit its own role through this endpoint.

The request object contains `operation` and its parameters. Omitted `scope` selects `client`. `list` accepts an optional `after` and returns `clients` and `next`. `add` takes `name`, `limit`, and optional `role` and returns `id` and `versioned_invitation`. `update` takes `id` and at least one of `name`, `limit` or `role`. `disconnect` and `revoke` take `id`. Client rows include a revision for edits and revocation. List pages fit the smallest of the protocol, authenticated client and known server route limits. They retain ID order. A row can carry a base64-encoded `name_b64` on the wire when JSON escaping would make the original name too large. The clients restore the original `name`. If a path can only carry the ID, the row includes `name_unavailable` and traversal can continue with `next`.

`client capabilities` advertises the expanded catalog as `management: 1`. The additional scopes are `session` (`list`, `disconnect`), `settings` (`get`, `set`), `server` (`status`, `version`, `network`, `time`, `sync_time`) and `udp_probe` (`prepare`). Session listing uses the same cursor convention. The UDP command issues a single-use ticket for an authenticated UDP echo on the server's check port, valid for 15 seconds. NTP requests run in a background worker with fixed commands and bounded execution. Read the execution state and kernel synchronization state with `server time`. The lifecycle of the MIGA service is managed over SSH.

The control owner retains at most 512 operation results for two minutes. Before executing a mutation it durably records the operation ID and a fingerprint of the command for its initiating invitation or the authenticated local CLI. SSH request IDs are 32 lowercase hexadecimal digits. Reuse with different parameters or a different operation returns `request_conflict`. Reads reusing mutation IDs also return `request_conflict`, even after the in-memory cache expires or the server restarts. A claimed mutation without a replayable result returns `operation_outcome_unknown`. The journal retains up to 65,536 mutation IDs per initiator. New mutations return `operation_history_full` after the quota is reached. Invitation issuance uses SQLite to keep retries idempotent per server key and issuing invitation. Replaying an issuance for a revoked destination invitation returns `client_revoked`. Invitation values and UDP ticket keys travel in the authorized response.

The personal limit zero removes the invitation's connection limit. Online revoke and disconnect retire matching sessions through the control owner. Each editable field records the revision in which it last changed. Patches based on the same revision can update disjoint fields. A change to the same field since that revision returns `revision_conflict`. Whole-invitation revocation checks the invitation's current revision. The daemon updates its logger level directly and atomically replaces its DNS chain under the configuration update lock. New DNS flows use the updated rules. Existing connection tracking entries can expire normally. On restart the daemon reconstructs its DNS rules from the saved configuration. VPN UDP tickets are bound to the initiating session generation and are invalidated when its administrative role changes. The SSH probe uses a ticket issued to the authenticated local CLI.

For standalone updates, stage `ServerVersion.inc` beside `update-v2.py` and the candidate ELF. The updater verifies that the candidate reports the version in this file.

Windows and Android use `install.sh --install IPV4 --bind-ipv4` for a fresh installation. The installer requires one interface owning the selected address. It stores that address in `host`, the device name in `interface`, and sets `snat_to_host` to true. The server binds its UDP sockets to this address and applies IPv4 SNAT to tunnel traffic on that interface. Linux must route the traffic through that device. The SSH endpoint may differ. Older clients use `install.sh --install HOST OUTGOING_INTERFACE` with MASQUERADE. Updates with `install.sh --update HOST` preserve the v2 host and NAT mode. The dispatcher calls `install-v2.sh` and `update-v2.py` respectively. It still accepts `--protocol-v2` as an installation alias. Stage installation scripts with `prepare-dependencies.sh` and the verified `miga_server` ELF. Updates also require `update-v2.py` and `ServerVersion.inc`. Dependency preparation runs before service changes, bootstraps Python for fresh installations and updates, and installs only missing required tools with apt-get/dnf/yum and bounded commands. Bash/coreutils and running systemd are prerequisites. Apt uses noninteractive, no-remove/no-upgrade and needrestart list-only mode; no full system upgrade is requested. Installed dependencies remain after MIGA rollback. It validates subnet and control-port conflicts, preserves diagnostics settings, verifies existing MIGA socket ownership, and replaces the binary only after preflight. It reuses the persistent VMXNET3 RX-ring helper. An existing unsupported configuration is rejected. The isolated installer integration fixture executes transformed copies of both shell installers and their Python blocks against temporary paths and command adapters; it performs no real installation or systemd/firewall changes. See [upgrade validation](tests/UPGRADE_VALIDATION.md) for coverage and limits.

### Online control ports

Run `miga-server control_ports get` to view the effective range. `check --first-port A --last-port B` validates UDP occupancy and the session-port reserve. `begin --first-port A --last-port B --revision N --request-id ID` starts the change. Use `status --id ID` to recover the result and `package --id ID` to retrieve the committed signed update. The same operations are available through the authorized 2.1 session administration catalog. The server requires at least three ports for a new range. A previously configured one- or two-port range can be inspected and used as the source of an SSH change.

The Linux control owner holds the configuration update lock during the operation. It reserves the candidate range against allocations and prepares its listeners and MIGA-owned firewall rules while keeping the current range available. The entry ticket verifies both directions on the candidate bootstrap port and each distinct scheduled port for 2.0 and 2.1. The pending state contains no persistent entry keys. The journal in the secure state directory retains the latest operation outcomes and confirmed packages. Expiration or restart before a durable confirmation retains the old configuration. Restart after durable confirmation completes the new configuration and recovers the same signed package. Authorized SSH `get` returns the package ID for the effective range, including a transition started over VPN. SSH `package` can retrieve it without an entry ticket. The service PID remains the same for an online change. Lifecycle commands are independent.

## Build and verification

Run `python3 miga_server/tests/run-v2-tests.py server-protocol` from the repository root on Linux to test provider selection and the datagram loop with socket pairs. Test v2 negotiation and delivery through a real TUN separately.

From the repository root on Linux:

```sh
python3 dependencies/build-linux.py
```

This verifies the pinned archive hashes and builds static libsodium, the pinned Noise-C revision with its sodium backend, and SQLite into `Build/protocol-v2/linux`. It installs nothing into the operating system. The server project runs this bootstrap before compilation and links those static archives. OpenSSL is required for the diagnostic TLS listener authenticated by single-use v2 tickets.

The isolated tests are described in [tests/README.md](tests/README.md). They use loopback UDP, a Unix datagram socketpair in place of TUN, temporary SQLite files, and local command stubs in place of iptables/conntrack. They bypass privileged `Initialize`; passing them does not establish real TUN/NAT/DNS-DNAT, firewall silence, PMTU delivery, installation/rollback, Amnezia coexistence or production performance.

Session sockets bind the wildcard IPv4 address, and ordinary UDP replies use the kernel route's source-address selection. Multihomed hosts, NAT and policy routing require explicit live verification together with Amnezia coexistence; the isolated loopback fixture does not establish that behavior.

## Diagnostics authorization

DiagnosticOpen=13 has an empty body and requires an active session. DiagnosticReply=14 returns port (2 bytes big-endian), SHA-256 certificate fingerprint (32 bytes), and a single-use random ticket (32 bytes); an empty body means unavailable. Session control protects all parameters. The separate TLS channel pins that certificate and requires authorize with the ticket before accepting commands. Tickets expire after 30 seconds; diagnostic connections after 5 minutes. Session close/revoke cancels access. See DIAGNOSTICS.md for local-only behavior and deployment requirements.

При успешной установке install-v2.sh удаляет оставшиеся от старого ServerCore правила OUTPUT, полностью подавляющие ICMP destination-unreachable (type 3), включая дубликаты. Удаляется только точная прежняя форма без дополнительных условий. Такие же записи удаляются из filter в /etc/iptables/rules.v4 и /etc/sysconfig/iptables с атомарной заменой файла и сохранением владельца/прав; другие правила не меняются. V2 не добавляет это подавление. Действующие политики firewall могут независимо ограничивать ICMP.
