package org.miga.android

import org.miga.core.DomainNames
import org.miga.core.Ipv4Interval

internal class PackagePreview(
    val before: SavedSettings, val after: SavedSettings, val changes: List<String>,
    val secrets: Map<String, InvitationSecret>, val replacedRefs: Set<String>,
)

internal sealed interface ImportTarget {
    val id: String
    data class Local(override val id: String) : ImportTarget
    data class New(override val id: String) : ImportTarget
    data class Skip(override val id: String) : ImportTarget
}

private fun endpoint(profile: ServerProfile, row: SharedServer) =
    profile.address == row.host && profile.firstPort == row.first && profile.lastPort == row.last

private fun sameAccess(local: ServerQr?, incoming: ServerQr?) = local != null && incoming != null &&
    local.publicKey == incoming.publicKey && local.clientId == incoming.clientId

private fun conflictingAccess(local: ServerQr?, incoming: ServerQr?) =
    local != null && incoming != null && !sameAccess(local, incoming)

private suspend fun localInvitations(old: SavedSettings, getSecret: suspend (String) -> InvitationSecret) =
    old.profiles.filterNot { it.requiresInvitation }.associate { profile ->
        val value = try { SessionValidator.server(profile, getSecret(profile.secretRef)).invitation }
            catch (_: SecretUnavailable) { null }
        profile.id to value
    }

private fun autoTargets(old: SavedSettings, pack: UserPackage, invitations: Map<String, String?>): Map<String, ImportTarget?> {
    val known = invitations.mapValues { (_, value) -> value?.let(::parseServerQr) }
    return pack.servers.associate { row ->
        val incoming = row.invitation?.let(::parseServerQr)
        val byId = old.profiles.filter { it.id == row.id }
        val byAccess = old.profiles.filter { sameAccess(known[it.id], incoming) }
        val byEndpoint = old.profiles.filter { endpoint(it, row) }
        val byIp = old.profiles.filter { it.address == row.host }
        val strong = (byId + byAccess).distinct()
        val buckets = if (pack.legacy) listOf(strong.filter { endpoint(it, row) }, byEndpoint)
            else listOf(strong, byEndpoint, byIp)
        val candidates = buckets.firstOrNull { it.isNotEmpty() }.orEmpty()
        val candidate = candidates.singleOrNull()
        val target = when {
            candidates.isEmpty() && row.routesOnly -> ImportTarget.Skip(row.id)
            candidates.isEmpty() -> ImportTarget.New(row.id)
            candidate == null -> null
            pack.legacy && endpoint(candidate, row) -> ImportTarget.Local(candidate.id)
            incoming != null && candidate.id in known && known[candidate.id] == null -> null
            conflictingAccess(known[candidate.id], incoming) -> null
            else -> ImportTarget.Local(candidate.id)
        }
        row.id to target
    }
}

internal suspend fun suggestImportTargets(old: SavedSettings, pack: UserPackage,
    getSecret: suspend (String) -> InvitationSecret): Map<String, ImportTarget?> =
    autoTargets(old, pack, if (pack.servers.any { it.invitation != null }) localInvitations(old, getSecret) else emptyMap())

internal suspend fun planImport(old: SavedSettings, pack: UserPackage, replace: Boolean, applyRouting: Boolean,
    firstImport: Boolean, manualTargets: Map<String, ImportTarget>? = null,
    getSecret: suspend (String) -> InvitationSecret): PackagePreview {
    val profiles = old.profiles.toMutableList()
    val secrets = mutableMapOf<String, InvitationSecret>()
    val replacedRefs = mutableSetOf<String>()
    val changes = mutableListOf<String>()
    val rows = pack.servers.associateBy { it.id }
    val invitations = if (pack.servers.any { it.invitation != null }) localInvitations(old, getSecret) else emptyMap()
    val choices = manualTargets ?: autoTargets(old, pack, invitations).mapValues { (id, target) ->
        requireNotNull(target) { "Выберите вручную профиль для «${rows.getValue(id).name}»" }
    }
    require(choices.keys == rows.keys) { "Укажите цель для каждого профиля из файла" }
    val newAnchors = mutableMapOf<String, SharedServer>()
    val mapping = rows.filterKeys { choices[it] !is ImportTarget.Skip }.mapValues { (source, sourceRow) ->
        when (val target = choices.getValue(source)) {
            is ImportTarget.Local -> old.profiles.singleOrNull { it.id == target.id }?.id
                ?: error("Выбранный локальный профиль больше недоступен")
            is ImportTarget.New -> {
                require(!sourceRow.routesOnly) { "Для маршрутов нужен существующий сервер" }
                val row = rows.getValue(target.id)
                val existing = old.profiles.find { it.id == row.id }
                val compatible = existing == null || endpoint(existing, row) &&
                    !conflictingAccess(invitations[existing.id]?.let(::parseServerQr), row.invitation?.let(::parseServerQr))
                val id = if (compatible) row.id else java.util.UUID.nameUUIDFromBytes(
                    "miga-user/new/${row.id}/${row.host}/${row.first}/${row.last}".toByteArray()).toString()
                val targetProfile = profiles.find { it.id == id }
                if (targetProfile == null) {
                    profiles += ServerProfile(id, row.name, row.host, row.first, row.last, newId(), requiresInvitation = true)
                    newAnchors[id] = row
                } else require(endpoint(targetProfile, row)) { "Идентификатор нового профиля уже занят" }
                id
            }
            is ImportTarget.Skip -> error("Сервер пропущен")
        }
    }
    val imported = pack.servers.filter { it.id in mapping }
    changes += pack.servers.filterNot { it.id in mapping }.map { "Пропустить маршруты для «${it.name}»: сервер не найден" }
    val groups = imported.groupBy { mapping.getValue(it.id) }
    for ((id, incoming) in groups) {
        val index = profiles.indexOfFirst { it.id == id }
        val target = profiles[index]
        val existing = old.profiles.any { it.id == id }
        changes += incoming.map { "«${it.name}» → ${if (existing) "«${target.name}»" else "новый «${target.name}»"}" }
        val oldInvitation = invitations[id]
        val offered = incoming.mapNotNull { row -> row.invitation?.takeIf { endpoint(target, row) } }.distinct()
        val invitation = when {
            !existing -> newAnchors[id]?.invitation
            pack.legacy && replace -> offered.singleOrNull()
            manualTargets == null && target.requiresInvitation -> offered.singleOrNull()
            else -> null
        }
        if (invitation != null && invitation != oldInvitation) {
            if (!target.requiresInvitation) replacedRefs += target.secretRef
            val updated = target.copy(secretRef = newId(), requiresInvitation = false)
            profiles[index] = updated
            secrets[updated.secretRef] = InvitationSecret(invitation)
            changes += "Записать клиентское приглашение для «${target.name}»"
        } else if (incoming.any { it.invitation != null && it.invitation != oldInvitation }) {
            changes += if (target.requiresInvitation) "Приглашение не назначено для «${target.name}»"
                else "Для «${target.name}» сохраняется локальное приглашение"
        }
    }
    val scope = mapping.values.toSet()
    val apps = old.assignments.toMutableMap()
    val ip = old.ipv4Rules.toMutableList()
    val domains = old.domainRules.toMutableList()
    val incomingApps = if (pack.platform == "android") {
        imported.flatMap { row -> row.apps.map { it to mapping.getValue(row.id) } }.distinct()
            .groupBy({ it.first }, { it.second }).mapValues { (app, targets) ->
                require(targets.size == 1) { "Приложение $app назначено разным целям. Укажите одну целевую запись." }
                targets.single()
            }
    } else emptyMap()
    val incomingIp = imported.flatMap { s -> s.ipv4.map { Ipv4Interval.parse(it) to mapping.getValue(s.id) } }.toSet()
    val incomingDomains = imported.flatMap { s -> s.domains.map { it to mapping.getValue(s.id) } }.toSet()
    for ((rule, owners) in incomingIp.groupBy({ it.first }, { it.second })) {
        require(owners.size == 1) { "IPv4 ${Ipv4Interval.canonical(rule)} назначен разным целям. Укажите одну целевую запись." }
    }
    for ((rule, owners) in incomingDomains.groupBy({ it.first }, { it.second })) {
        require(owners.size == 1) { "Домен $rule назначен разным целям. Укажите одну целевую запись." }
    }
    if (replace && !pack.legacy) {
        if (pack.platform == "android") apps.entries.removeAll { (app, owner) ->
            (owner in scope && incomingApps[app] != owner).also { if (it) changes += "Удалить назначение $app" }
        }
        ip.removeAll { row -> (row.profileId in scope && (Ipv4Interval.parse(row.expression) to row.profileId) !in incomingIp)
            .also { if (it) changes += "Удалить IPv4 ${row.expression}" } }
        domains.removeAll { row -> (row.profileId in scope && (row.pattern to row.profileId) !in incomingDomains)
            .also { if (it) changes += "Удалить домен ${row.pattern}" } }
    }
    val library = if (!replace || pack.legacy) old.library else old.library.copy(lists = old.library.lists.map { list ->
        if (list.source.isNotEmpty()) return@map list
        val owners = old.library.assignments.filterValues { list.id in it }.keys
        val owner = owners.firstOrNull { it in scope } ?: return@map list
        val retained = list.copy(
            apps = if (pack.platform != "android") list.apps else list.apps.filter { incomingApps[it] == owner },
            domains = list.domains.filter { (it to owner) in incomingDomains },
            ips = list.ips.filter { (Ipv4Interval.parse(it) to owner) in incomingIp }
        )
        if (retained != list) {
            require(owners.size == 1) { "Сначала выберите один сервер для списка «${list.name}»" }
            (list.apps - retained.apps.toSet()).forEach { changes += "Удалить приложение $it из «${list.name}»" }
            (list.domains - retained.domains.toSet()).forEach { changes += "Удалить домен $it из «${list.name}»" }
            (list.ips - retained.ips.toSet()).forEach { changes += "Удалить IP $it из «${list.name}»" }
        }
        retained
    })
    val local = library.assignments.flatMap { (owner, refs) ->
        library.lists.filter { it.source.isEmpty() && it.id in refs }.map { it to owner }
    }
    val knownApps = local.flatMap { (list, owner) -> list.apps.map { it to owner } }.groupBy({ it.first }, { it.second })
    val addedDomains = mutableListOf<SavedDomainRule>()
    val knownDomains = local.flatMap { (list, owner) -> list.domains.map { it to owner } }.toMutableList()
    knownDomains += domains.map { it.pattern to it.profileId }
    fun conflict(key: String) {
        require(!replace) { "Конфликт с правилом вне области замены: $key. Выберите дополнение или отредактируйте правило." }
        changes += "Конфликт $key — оставить локальный маршрут"
    }
    val intervals = ip.map { Ipv4Interval.parse(it.expression) to it.profileId }.toMutableList()
    intervals += local.flatMap { (list, owner) -> list.ips.map { Ipv4Interval.parse(it) to owner } }
    for (s in imported) {
        val id = mapping.getValue(s.id)
        val targetName = profiles.first { it.id == id }.name
        if (pack.platform == "android") for (app in s.apps) {
            if (id in knownApps[app].orEmpty()) continue
            val owner = apps[app] ?: knownApps[app]?.firstOrNull()
            if (owner != null && owner != id) conflict(app)
            else if (owner == null) { apps[app] = id; changes += "Добавить $app → $targetName" }
        } else if (s.apps.isNotEmpty()) changes += "Пропустить процессов Windows: ${s.apps.size} («${s.name}»)"
        for (expr in s.ipv4) {
            val interval = Ipv4Interval.parse(expr)
            if ((interval to id) in intervals) continue
            if (intervals.any { (v, owner) -> owner != id && v.overlaps(interval) }) conflict(expr)
            else {
                ip += SavedIpv4Rule(newId(), id, expr)
                intervals += interval to id
                changes += "Добавить $expr → $targetName"
            }
        }
        for (pattern in s.domains) {
            if ((pattern to id) in knownDomains || addedDomains.any { it.pattern == pattern && it.profileId == id }) continue
            if (knownDomains.any { (value, owner) -> owner != id && DomainNames.overlap(value, pattern) }) conflict(pattern)
            else {
                addedDomains += SavedDomainRule(newId(), id, pattern)
                if (pack.firstDomainWins) knownDomains += pattern to id
                changes += "Добавить $pattern → $targetName"
            }
        }
    }
    val routes = old.copy(profiles = profiles, assignments = apps, ipv4Rules = ip,
        domainRules = domains + addedDomains, library = library)
    val hasExceptions = addedDomains.any { a ->
        addedDomains.any { b -> a.profileId != b.profileId && DomainNames.overlap(a.pattern, b.pattern) }
    }
    val merged = if (hasExceptions) {
        val nested = routes.unified()
        val incoming = addedDomains.associate { it.pattern to it.profileId }
        val domainChoices = nested.library.choices.toMutableMap()
        val active = profiles.map { if (it.id in incoming.values) it.copy(enabled = true) else it }
        for (issue in RoutePlan(nested.copy(profiles = active)).intersections) {
            if (issue.tab != RouteTab.DOMAINS || issue.candidates.any { it.value !in incoming }) continue
            val winner = issue.participants.firstOrNull { it.list.source.isEmpty() && it.value == issue.value && it.profile.id == incoming[issue.value] } ?: continue
            domainChoices[issue.key] = winner.list.id
            changes += "Приоритет для ${issue.value} у сервера «${winner.profile.name}»."
        }
        nested.copy(library = nested.library.copy(choices = domainChoices))
    } else routes
    var full = old.full
    pack.settings?.strictFullMode?.let { strict ->
        if (strict != full.strict) changes += "Строгий режим: ${if (strict) "включить" else "выключить"}"
        full = full.copy(strict = strict)
    }
    var active = old.activeProfileId ?: profiles.firstOrNull()?.id
    if (applyRouting && pack.routing?.primary in mapping) {
        checkNotNull(pack.routing)
        active = mapping.getValue(pack.routing.primary)
        full = full.copy(enabled = !pack.routing.split, profileId = active)
        changes += "Основной сервер «${profiles.first { it.id == active }.name}», режим " +
            if (pack.routing.split) "по правилам" else "полный"
    } else if (applyRouting && pack.routing != null) changes += "Пропустить режим маршрутизации: основной сервер не найден"
    if (firstImport && pack.routing == null && pack.servers.size == 1) {
        val server = pack.servers.single()
        if (server.invitation != null && server.apps.isEmpty() && server.domains.isEmpty() && server.ipv4.isEmpty()) {
            active = mapping.getValue(server.id)
            full = full.copy(enabled = true, profileId = active)
            changes += "Основной сервер «${server.name}», полный режим для публичного IPv4 TCP/UDP"
        }
    }
    val result = merged.copy(activeProfileId = active, full = full)
    SettingsCodec.validate(result)
    return PackagePreview(old, result, changes, secrets, replacedRefs)
}
