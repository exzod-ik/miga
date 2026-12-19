package org.miga.android

import org.miga.core.DomainNames
import org.miga.core.Ipv4Interval
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.URI
import java.util.UUID

data class RuleList(
    val id: String = UUID.randomUUID().toString(),
    val name: String = "",
    val apps: List<String> = emptyList(),
    val domains: List<String> = emptyList(),
    val ips: List<String> = emptyList(),
    val source: String = "",
    val remoteId: Long = 0,
    val version: Long = 0
) {
    val count get() = apps.size + domains.size + ips.size

    fun normalized(): RuleList {
        require(name.isNotBlank() && name.length <= 100) { "Укажите название списка" }
        require(count <= if (source.isEmpty()) 10000 else 1000) { "Превышен лимит правил списка" }
        require(apps.all(::validPackage)) { "Проверьте имена пакетов Android" }
        require(source.isEmpty() || validSource(source) && remoteId > 0 && version > 0) { "Некорректный источник" }
        return copy(name = name.trim(), apps = apps.distinct(), domains = domains.map(DomainNames::pattern).distinct(),
            ips = ips.map(Ipv4Interval::normalize).distinct())
    }

    fun overlap(other: RuleList): String? {
        val packages = other.apps.toSet()
        apps.firstOrNull { it in packages }?.let { return it }
        domains.firstOrNull { a -> other.domains.any { DomainNames.overlap(a, it) } }?.let { return it }
        val ranges = other.ips.map(Ipv4Interval::parse)
        return ips.firstOrNull { ip ->
            val interval = Ipv4Interval.parse(ip)
            ranges.any(interval::overlaps)
        }
    }

    companion object {
        private val packageName = Regex("[A-Za-z0-9_]+(\\.[A-Za-z0-9_]+)+")
        fun validPackage(value: String) = value.length <= 255 && value.matches(packageName)
        fun validSource(value: String) = runCatching {
            val uri = URI(value)
            value.length <= 1024 && uri.scheme == "https" && uri.host != null && uri.userInfo == null &&
                uri.query == null && uri.fragment == null
        }.getOrDefault(false)
    }
}

data class RuleLibrary(
    val lists: List<RuleList> = emptyList(),
    val assignments: Map<String, Map<String, Boolean>> = emptyMap(),
    val muted: Set<String> = emptySet(),
    val choices: Map<String, String> = emptyMap(),
    val enableWhenAssigned: Set<String> = emptySet()
) {
    fun localCopy(source: String, remoteId: Long): RuleList? {
        if (remoteId <= 0 || source.isEmpty()) return null
        val catalog = URI(source).normalize()
        fun URI.portOrDefault() = if (port < 0) 443 else port
        return lists.firstOrNull { list ->
            if (list.remoteId != remoteId || list.source.isEmpty()) return@firstOrNull false
            val saved = URI(list.source).normalize()
            saved.host.equals(catalog.host, ignoreCase = true) && saved.portOrDefault() == catalog.portOrDefault() &&
                saved.rawPath.trimEnd('/') == catalog.rawPath.trimEnd('/')
        }
    }

    fun store(list: RuleList): RuleLibrary {
        if (lists.any { it.id == list.id })
            return copy(lists = lists.map { if (it.id == list.id) list else it })
        require(localCopy(list.source, list.remoteId) == null) { "Этот список уже добавлен." }
        return copy(lists = lists + list)
    }

    fun without(id: String) = copy(assignments = assignments - id, muted = muted - id)

    internal fun edit(target: RuleList, transfers: Map<Pair<String, RouteTab>, Set<String>>): RuleLibrary {
        require(target.source.isEmpty())
        var next = this
        for ((key, selected) in transfers) {
            val (id, tab) = key
            val from = next.lists.single { it.id == id && it.source.isEmpty() && id != target.id }
            next = next.store(when (tab) {
                RouteTab.APPS -> from.copy(apps = from.apps - selected.intersect(target.apps))
                RouteTab.DOMAINS -> from.copy(domains = from.domains - selected.intersect(target.domains))
                RouteTab.IP -> from.copy(ips = from.ips - selected.intersect(target.ips))
            })
        }
        return next.store(target)
    }

    fun assign(server: String, list: String, active: Boolean?): RuleLibrary {
        val entries = assignments[server].orEmpty().toMutableMap()
        if (active == null) entries.remove(list) else entries[list] = active
        return copy(assignments = if (entries.isEmpty()) assignments - server else assignments + (server to entries),
            enableWhenAssigned = if (active == null) enableWhenAssigned else enableWhenAssigned - list)
    }

    fun bind(list: String, server: String?, active: Boolean): RuleLibrary {
        val cleared = assignments.keys.fold(this) { lib, id -> lib.assign(id, list, null) }
        if (server != null) return cleared.assign(server, list, active)
        return cleared.copy(enableWhenAssigned = if (active) enableWhenAssigned + list else enableWhenAssigned - list)
    }

    fun uniqueName(base: String, except: String? = null): String {
        var name = base.take(100)
        var i = 1
        while (lists.any { it.id != except && it.name.equals(name, true) }) name = base.take(90) + " (${++i})"
        return name
    }

    fun availableFor(server: String) = lists.filterNot { it.id in assignments[server].orEmpty() }

    fun transfersTo(target: ServerProfile, profiles: List<ServerProfile>, selected: Set<String>): Map<String, ServerProfile> {
        if (!target.enabled) return emptyMap()
        return buildMap {
            for (profile in profiles) {
                if (!profile.enabled || profile.id == target.id) continue
                assignments[profile.id]?.forEach { (id, active) ->
                    if (active && id in selected) put(id, profile)
                }
            }
        }
    }

    fun activate(server: String, selected: Set<String>, transfers: Map<String, ServerProfile>): RuleLibrary {
        val next = assignments.toMutableMap()
        for ((id, previous) in transfers) {
            if (id in selected && assignments[previous.id]?.get(id) == true) {
                next[previous.id] = next.getValue(previous.id) + (id to false)
            }
        }
        next[server] = assignments[server].orEmpty() + selected.associateWith { true }
        return copy(assignments = next, enableWhenAssigned = enableWhenAssigned - selected)
    }

    fun remove(id: String) = assignments.keys.fold(copy(lists = lists.filterNot { it.id == id },
        enableWhenAssigned = enableWhenAssigned - id)) { lib, server ->
        lib.assign(server, id, null)
    }

    fun validate(settings: SavedSettings) {
        val ids = lists.map { it.id }.toSet()
        require(ids.size == lists.size && ids.size <= 1100 && lists.sumOf { it.count } <= 13000)
        require(lists.all { UUID.fromString(it.id).toString() == it.id && it.normalized() == it })
        require(lists.map { it.name.lowercase() }.distinct().size == lists.size) { "Такое название уже занято" }
        val profiles = settings.profiles.associateBy { it.id }
        require(profiles.keys.containsAll(muted) && profiles.keys.containsAll(assignments.keys))
        require(ids.containsAll(enableWhenAssigned))
        val owners = mutableSetOf<String>()
        assignments.forEach { (server, refs) ->
            require(ids.containsAll(refs.keys) && refs.keys.none { it in enableWhenAssigned })
            if (profiles.getValue(server).enabled) refs.forEach { (id, active) ->
                require(!active || owners.add(id)) { "Список уже активен на другом сервере. Проверьте назначение в списках правил." }
            }
        }
    }

    fun write(out: DataOutputStream) {
        fun strings(items: Collection<String>) { out.writeInt(items.size); items.forEach(out::writeUTF) }
        out.writeInt(lists.size)
        lists.forEach {
            out.writeUTF(it.id); out.writeUTF(it.name)
            strings(it.apps); strings(it.domains); strings(it.ips)
            out.writeUTF(it.source); out.writeLong(it.remoteId); out.writeLong(it.version)
        }
        out.writeInt(assignments.size)
        assignments.forEach { (server, refs) ->
            out.writeUTF(server); out.writeInt(refs.size)
            refs.forEach { (id, active) -> out.writeUTF(id); out.writeBoolean(active) }
        }
        strings(muted)
        out.writeInt(choices.size)
        choices.forEach { (key, id) -> out.writeUTF(key); out.writeUTF(id) }
        strings(enableWhenAssigned)
    }

    companion object {
        fun read(input: DataInputStream, version: Int): RuleLibrary {
            fun count(max: Int = 1100) = input.readInt().also { require(it in 0..max) }
            fun strings() = List(count(10000)) { input.readUTF() }
            val lists = List(count()) {
                RuleList(input.readUTF(), input.readUTF(), strings(), strings(), strings(),
                    input.readUTF(), input.readLong(), input.readLong())
            }
            val refs = mutableMapOf<String, Map<String, Boolean>>()
            repeat(count()) {
                val server = input.readUTF()
                val map = mutableMapOf<String, Boolean>()
                repeat(count()) { require(map.put(input.readUTF(), input.readBoolean()) == null) }
                require(refs.put(server, map) == null)
            }
            val muted = strings().toSet()
            val choices = mutableMapOf<String, String>()
            if (version >= 12) repeat(count(26000)) {
                val key = input.readUTF()
                require(key.length == 64 && choices.put(key, input.readUTF()) == null)
            }
            val pending = if (version >= 13) strings().toSet() else emptySet()
            return RuleLibrary(lists, refs, muted, choices, pending)
        }
    }
}

internal fun SavedSettings.manual(server: ServerProfile) = RuleList(server.id, "Ручной список · " + server.name,
    assignments.filterValues { it == server.id }.keys.toList(), domainRules.filter { it.profileId == server.id }.map { it.pattern },
    ipv4Rules.filter { it.profileId == server.id }.map { it.expression })

internal fun SavedSettings.activeLists(profile: ServerProfile): List<RuleList> {
    if (!profile.enabled || profile.hiddenFromRoutes) return emptyList()
    val links = library.assignments[profile.id].orEmpty()
    return listOfNotNull(manual(profile).takeUnless { profile.id in library.muted }) +
        library.lists.filter { links[it.id] == true }
}

internal fun SavedSettings.libraryWithManualRules(servers: List<ServerProfile>): RuleLibrary {
    if (assignments.isEmpty() && domainRules.isEmpty() && ipv4Rules.isEmpty()) return library
    var lib = library
    for (profile in servers) {
        val old = manual(profile)
        if (old.count == 0) continue
        var i = 0
        var id: String
        do {
            id = UUID.nameUUIDFromBytes("local:${profile.id}:${i++}".toByteArray()).toString()
        } while (lib.lists.any { it.id == id })
        val list = old.copy(id = id, name = lib.uniqueName("Мои правила · " + profile.name)).normalized()
        lib = lib.store(list).bind(id, profile.id, profile.id !in library.muted)
    }
    return lib
}

internal fun SavedSettings.unified(): SavedSettings {
    if (assignments.isEmpty() && domainRules.isEmpty() && ipv4Rules.isEmpty()) return this
    return copy(assignments = emptyMap(), domainRules = emptyList(), ipv4Rules = emptyList(),
        library = libraryWithManualRules(profiles).copy(muted = emptySet()))
}

internal class Origin(val list: RuleList, val profile: ServerProfile, val value: String)
internal data class Intersection(val tab: RouteTab, val value: String, val key: String, val group: String,
    val participants: List<Origin>, val candidates: List<Origin>, val winner: Origin?) {
    fun affects(id: String) = participants.any { it.list.id == id && it.profile.id != winner?.profile?.id }
    val message get() = if (winner == null) "Конфликт · $value" else "$value → ${winner.profile.name} · ${winner.list.name}"
}

internal inline fun forEachParentWildcard(name: String, visit: (String) -> Unit) {
    var suffix = name.removePrefix("*.")
    while ('.' in suffix) {
        if (name != "*.$suffix") visit("*.$suffix")
        suffix = suffix.substringAfter('.')
    }
}

internal class RoutePlan(saved: SavedSettings) {
    val intersections = mutableListOf<Intersection>()
    val conflicts = mutableListOf<String>()
    val apps = mutableMapOf<String, String>()
    val ips = mutableListOf<SavedIpv4Rule>()
    val domains = mutableListOf<SavedDomainRule>()

    init {
        val manualDomains = saved.domainRules.associateBy { it.profileId to it.pattern }
        val manualIps = saved.ipv4Rules.associateBy { it.profileId to Ipv4Interval.parse(it.expression) }
        val inactiveDomains by lazy(LazyThreadSafetyMode.NONE) {
            saved.routeProfiles.filterNot { it.enabled }.flatMap { profile ->
                saved.activeLists(profile.copy(enabled = true)).filter { it.source.isEmpty() }.flatMap { list ->
                    list.domains.map { Origin(list, profile, it) }
                }
            }.groupBy { it.value }
        }
        fun resolve(tab: RouteTab, value: String, rules: Collection<Origin>): String? {
            val first = rules.first().profile.id
            if (rules.all { it.profile.id == first }) return first
            val local = rules.any { it.list.source.isEmpty() }
            val top = rules.filter { it.list.source.isEmpty() == local }.distinctBy { it.list.id }.sortedBy { it.list.id }
            fun groupOf(owners: List<Origin>) = tab.name + ":" + owners.joinToString("|") { it.list.id + "@" + it.profile.id }
            fun choiceKey(group: String) = java.math.BigInteger(1, java.security.MessageDigest.getInstance("SHA-256")
                .digest("$group:$value".toByteArray())).toString(16).padStart(64, '0')
            val group = groupOf(top)
            var key = choiceKey(group)
            if (tab == RouteTab.DOMAINS && local && saved.library.choices.isNotEmpty() &&
                key !in saved.library.choices && inactiveDomains.isNotEmpty()) {
                val owners = top.toMutableList()
                forEachParentWildcard(value) { owners.addAll(inactiveDomains[it].orEmpty()) }
                if (owners.size > top.size) {
                    val fullKey = choiceKey(groupOf(owners.distinctBy { it.list.id }.sortedBy { it.list.id }))
                    val selected = saved.library.choices[fullKey]
                    if (rules.any { it.list.id == selected && it.value == value }) key = fullKey
                }
            }
            val winner = if (top.all { it.profile.id == top.first().profile.id }) top.first()
                else top.find { it.list.id == saved.library.choices[key] }
            intersections.add(Intersection(tab, value, key, group, rules.toList(), top, winner))
            if (winner == null) conflicts.add(value + " · " + top.joinToString { it.profile.name })
            return winner?.profile?.id
        }
        val packages = mutableMapOf<String, MutableList<Origin>>()
        val patterns = mutableMapOf<String, MutableList<Origin>>()
        val points = sortedMapOf<java.math.BigInteger, MutableList<Pair<Origin, Int>>>()
        for (profile in saved.routeProfiles) for (list in saved.activeLists(profile)) {
            list.apps.forEach { packages.getOrPut(it) { mutableListOf() }.add(Origin(list, profile, it)) }
            list.domains.forEach { patterns.getOrPut(it) { mutableListOf() }.add(Origin(list, profile, it)) }
            list.ips.forEach {
                val ip = Ipv4Interval.parse(it)
                val rule = Origin(list, profile, it)
                points.getOrPut(ip.first) { mutableListOf() }.add(rule to 1)
                points.getOrPut(ip.last + java.math.BigInteger.ONE) { mutableListOf() }.add(rule to -1)
            }
        }
        packages.forEach { (app, owners) -> resolve(RouteTab.APPS, app, owners)?.let { apps[app] = it } }
        patterns.forEach { (name, owners) ->
            val matches = owners.toMutableList()
            forEachParentWildcard(name) { patterns[it]?.let(matches::addAll) }
            resolve(RouteTab.DOMAINS, name, matches)?.let {
                domains.add(manualDomains[it to name] ?: SavedDomainRule("domain-" + domains.size, it, name))
            }
        }
        val current = mutableSetOf<Origin>()
        var start = java.math.BigInteger.ZERO
        points.forEach { (point, changes) ->
            if (current.isNotEmpty()) {
                val interval = Ipv4Interval(start, point - java.math.BigInteger.ONE)
                val range = Ipv4Interval.canonical(interval)
                resolve(RouteTab.IP, range, current)?.let {
                    ips.add(manualIps[it to interval] ?: SavedIpv4Rule("ip-" + ips.size, it, range))
                }
            }
            changes.forEach { (rule, delta) -> if (delta > 0) current.add(rule) else current.remove(rule) }
            start = point
        }
    }
}

internal fun RuleLibrary.withCatalog(items: List<CatalogItem>, server: String?, active: Boolean): RuleLibrary =
    items.fold(this) { lib, item ->
        val list = requireNotNull(item.list)
        lib.store(list.copy(name = lib.uniqueName(list.name))).bind(list.id, server, active)
    }

internal fun SavedSettings.catalogWarning(library: RuleLibrary, ids: Set<String>): String? {
    val affected = RoutePlan(copy(library = library)).intersections.filter { row ->
        row.participants.any { it.list.id in ids }
    }
    if (affected.isEmpty()) return null
    val conflicts = affected.count { it.winner == null }
    return buildString {
        append("Пересечений с приоритетом: ${affected.size - conflicts}. Конфликтов: $conflicts.")
        if (conflicts > 0) append(" Выберите сервер для конфликтующих правил в «Списках правил».")
        for (row in affected.sortedBy { it.winner != null }) {
            append("\n\n")
            append(when {
                row.winner == null -> "⊗ "
                row.winner.list.source.isEmpty() -> "⚠ Приоритет локального списка · "
                else -> "⚠ Приоритет · "
            })
            append(row.message)
            append("\n")
            append(row.participants.map { "${it.list.name} → ${it.profile.name}" }.distinct().joinToString())
        }
    }
}

internal fun RoutePlan.changesTo(after: RoutePlan): String {
    val before = intersections.associateBy { it.tab to it.value }
    return after.intersections.mapNotNull {
        val old = before[it.tab to it.value]?.winner?.profile
        if (old?.id == it.winner?.profile?.id) null
        else "\n${it.value}: ${old?.name ?: "Конфликт"} → ${it.winner?.profile?.name ?: "Конфликт"}"
    }.joinToString("")
}
