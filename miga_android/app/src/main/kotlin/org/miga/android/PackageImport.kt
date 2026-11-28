package org.miga.android

import org.miga.core.DomainNames
import org.miga.core.Ipv4Interval

internal class PackagePreview(
    val before: SavedSettings, val after: SavedSettings, val changes: List<String>,
    val secrets: Map<String, InvitationSecret>, val replacedRefs: Set<String>,
)

internal suspend fun planImport(old: SavedSettings, pack: UserPackage, replace: Boolean, applyRouting: Boolean,
    firstImport: Boolean, getSecret: suspend (String) -> InvitationSecret): PackagePreview {
    val profiles = old.profiles.toMutableList()
    val mapping = mutableMapOf<String, String>()
    val secrets = mutableMapOf<String, InvitationSecret>()
    val replacedRefs = mutableSetOf<String>()
    val changes = mutableListOf<String>()
    fun endpoint(p: ServerProfile, s: SharedServer) = p.address == s.host && p.firstPort == s.first && p.lastPort == s.last
    for (s in pack.servers) {
        val byId = old.profiles.find { it.id == s.id }
        require(byId == null || endpoint(byId, s)) { "UUID профиля ${s.name} уже занят другим адресом" }
        val candidates = old.profiles.filter { endpoint(it, s) }
        if (byId == null && candidates.isNotEmpty()) {
            require(candidates.size == 1 && pack.servers.count { endpoint(candidates.first(), it) } == 1) {
                "Неоднозначный адрес профиля ${s.name}"
            }
        }
        val existing = byId ?: candidates.singleOrNull()
        val id = existing?.id ?: s.id
        require(id !in mapping.values) { "Два профиля файла соответствуют одной локальной записи" }
        mapping[s.id] = id
        var p = existing ?: ServerProfile(id, s.name, s.host, s.first, s.last, newId(), requiresInvitation = true)
        changes += if (existing == null) "Добавить профиль «${s.name}»" else "Существующий профиль «${p.name}»"
        if (replace && !pack.legacy && p.name != s.name) {
            changes += "Переименовать «${p.name}» в «${s.name}»"
            p = p.copy(name = s.name)
        }
        if (s.invitation != null) {
            val previous = if (p.requiresInvitation) null else try { getSecret(p.secretRef).invitation }
                catch (_: SecretUnavailable) { null }
            if (previous != s.invitation) {
                if (previous == null || replace) {
                    if (!p.requiresInvitation) replacedRefs += p.secretRef
                    p = p.copy(secretRef = newId(), requiresInvitation = false)
                    secrets[p.secretRef] = InvitationSecret(s.invitation)
                    changes += "Записать клиентское приглашение для «${p.name}»"
                } else changes += "Конфликт доступа «${p.name}» — сохранить локальное приглашение"
            } else changes += "Доступ «${p.name}» уже сохранён"
        } else changes += if (p.requiresInvitation) "«${p.name}» — только настройки" else "Сохранить действующий доступ «${p.name}»"
        if (existing == null) profiles += p else profiles[profiles.indexOfFirst { it.id == id }] = p
    }
    val scope = mapping.values.toSet()
    val apps = old.assignments.toMutableMap()
    val ip = old.ipv4Rules.toMutableList()
    val domains = old.domainRules.toMutableList()
    val incomingApps = pack.servers.flatMap { s -> s.apps.map { it to mapping.getValue(s.id) } }.toMap()
    val incomingIp = pack.servers.flatMap { s -> s.ipv4.map { Ipv4Interval.parse(it) to mapping.getValue(s.id) } }.toSet()
    val incomingDomains = pack.servers.flatMap { s -> s.domains.map { it to mapping.getValue(s.id) } }.toSet()
    if (replace && !pack.legacy) {
        if (pack.platform == "android") apps.entries.removeAll { (app, owner) ->
            (owner in scope && incomingApps[app] != owner).also { if (it) changes += "Удалить назначение $app" }
        }
        ip.removeAll { row -> (row.profileId in scope && (Ipv4Interval.parse(row.expression) to row.profileId) !in incomingIp)
            .also { if (it) changes += "Удалить IPv4 ${row.expression}" } }
        domains.removeAll { row -> (row.profileId in scope && (row.pattern to row.profileId) !in incomingDomains)
            .also { if (it) changes += "Удалить домен ${row.pattern}" } }
    }
    fun conflict(key: String) {
        require(!replace) { "Конфликт с правилом вне области замены: $key. Выберите дополнение или отредактируйте правило." }
        changes += "Конфликт $key — оставить локальный маршрут"
    }
    val intervals = ip.map { Ipv4Interval.parse(it.expression) to it.profileId }.toMutableList()
    for (s in pack.servers) {
        val id = mapping.getValue(s.id)
        if (pack.platform == "android") for (app in s.apps) {
            val owner = apps[app]
            if (owner != null && owner != id) conflict(app)
            else if (owner == null) { apps[app] = id; changes += "Добавить $app → ${s.name}" }
        } else if (s.apps.isNotEmpty()) changes += "Пропустить процессов Windows: ${s.apps.size} («${s.name}»)"
        for (expr in s.ipv4) {
            val interval = Ipv4Interval.parse(expr)
            if ((interval to id) in intervals) continue
            if (intervals.any { (v, owner) -> owner != id && v.overlaps(interval) }) conflict(expr)
            else {
                ip += SavedIpv4Rule(newId(), id, expr)
                intervals += interval to id
                changes += "Добавить $expr → ${s.name}"
            }
        }
        for (pattern in s.domains) {
            if (domains.any { it.pattern == pattern && it.profileId == id }) continue
            if (domains.any { it.profileId != id && DomainNames.overlap(it.pattern, pattern) }) conflict(pattern)
            else { domains += SavedDomainRule(newId(), id, pattern); changes += "Добавить $pattern → ${s.name}" }
        }
    }
    var full = old.full
    var active = old.activeProfileId ?: profiles.firstOrNull()?.id
    if (applyRouting && pack.routing != null) {
        active = mapping.getValue(pack.routing.primary)
        full = full.copy(enabled = !pack.routing.split, profileId = active)
        changes += "Основной сервер «${profiles.first { it.id == active }.name}», режим " +
            if (pack.routing.split) "по правилам" else "полный"
    }
    if (firstImport && pack.routing == null && pack.servers.size == 1) {
        val server = pack.servers.single()
        if (server.invitation != null && server.apps.isEmpty() && server.domains.isEmpty() && server.ipv4.isEmpty()) {
            active = mapping.getValue(server.id)
            full = full.copy(enabled = true, profileId = active)
            changes += "Основной сервер «${server.name}», полный режим для публичного IPv4 TCP/UDP"
        }
    }
    val result = old.copy(profiles = profiles, assignments = apps, ipv4Rules = ip, domainRules = domains,
        activeProfileId = active, full = full)
    SettingsCodec.validate(result)
    return PackagePreview(old, result, changes, secrets, replacedRefs)
}
