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
        require(count <= 1000) { "Допустимо до 1000 правил в списке" }
        require(apps.all { it.matches(packageName) && it.length <= 255 }) { "Проверьте имена пакетов Android" }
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
    val muted: Set<String> = emptySet()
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

    fun assign(server: String, list: String, active: Boolean?): RuleLibrary {
        val entries = assignments[server].orEmpty().toMutableMap()
        if (active == null) entries.remove(list) else entries[list] = active
        return copy(assignments = if (entries.isEmpty()) assignments - server else assignments + (server to entries))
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
        return copy(assignments = next)
    }

    fun remove(id: String) = assignments.keys.fold(copy(lists = lists.filterNot { it.id == id })) { lib, server ->
        lib.assign(server, id, null)
    }

    fun validate(settings: SavedSettings) {
        val ids = lists.map { it.id }.toSet()
        require(ids.size == lists.size && ids.size <= 1000 && lists.sumOf { it.count } <= 10000)
        require(lists.all { UUID.fromString(it.id).toString() == it.id && it.normalized() == it })
        require(lists.map { it.name.lowercase() }.distinct().size == lists.size) { "Такое название уже занято" }
        val profiles = settings.profiles.associateBy { it.id }
        require(profiles.keys.containsAll(muted) && profiles.keys.containsAll(assignments.keys))
        val owners = mutableSetOf<String>()
        assignments.forEach { (server, refs) ->
            require(ids.containsAll(refs.keys))
            if (profiles.getValue(server).enabled) refs.forEach { (id, active) ->
                require(!active || owners.add(id)) { "Список уже активен на другом сервере. Отключите его в маршрутах." }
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
    }

    companion object {
        fun read(input: DataInputStream): RuleLibrary {
            fun count() = input.readInt().also { require(it in 0..1000) }
            fun strings() = List(count()) { input.readUTF() }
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
            return RuleLibrary(lists, refs, strings().toSet())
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

internal class RoutePlan(saved: SavedSettings) {
    val conflicts = mutableListOf<String>()
    val apps = mutableMapOf<String, String>()
    val ips = mutableListOf<SavedIpv4Rule>()
    val domains = mutableListOf<SavedDomainRule>()

    fun noRouteAfterConflicts(directAvailable: Boolean) = conflicts.isNotEmpty() && apps.isEmpty() &&
        (!directAvailable || ips.isEmpty() && domains.isEmpty())

    init {
        val names = saved.profiles.associate { it.id to it.name }
        fun warn(value: String, owners: Collection<String>) {
            if (conflicts.size < 100) conflicts.add(value + " · " + owners.joinToString { names.getValue(it) })
            else if (conflicts.size == 100) conflicts.add("Есть и другие пересечения")
        }
        val manualDomains = saved.domainRules.associateBy { it.profileId to it.pattern }
        val manualIps = saved.ipv4Rules.associateBy { it.profileId to Ipv4Interval.parse(it.expression) }
        val packages = mutableMapOf<String, MutableSet<String>>()
        val patterns = mutableMapOf<String, MutableSet<String>>()
        val points = sortedMapOf<java.math.BigInteger, MutableList<Pair<String, Int>>>()
        saved.routeProfiles.forEach { profile ->
            val id = profile.id
            saved.activeLists(profile).forEach { list ->
                list.apps.forEach { packages.getOrPut(it) { mutableSetOf() }.add(id) }
                list.domains.forEach { patterns.getOrPut(it) { mutableSetOf() }.add(id) }
                list.ips.map(Ipv4Interval::parse).forEach { ip ->
                    points.getOrPut(ip.first) { mutableListOf() }.add(id to 1)
                    points.getOrPut(ip.last + java.math.BigInteger.ONE) { mutableListOf() }.add(id to -1)
                }
            }
        }
        packages.forEach { (app, owners) -> if (owners.size == 1) apps[app] = owners.single() else warn(app, owners) }
        patterns.forEach { (name, owners) ->
            owners.forEach { domains.add(manualDomains[it to name] ?: SavedDomainRule("domain-" + domains.size, it, name)) }
            val matches = owners.toMutableSet()
            var suffix = name.removePrefix("*.")
            while ('.' in suffix) {
                patterns["*." + suffix]?.let(matches::addAll)
                suffix = suffix.substringAfter('.')
            }
            if (matches.size > 1) warn(name, matches)
        }
        val current = mutableMapOf<String, Int>()
        var start = java.math.BigInteger.ZERO
        points.forEach { (point, changes) ->
            if (current.isNotEmpty()) {
                val interval = Ipv4Interval(start, point - java.math.BigInteger.ONE)
                val range = Ipv4Interval.canonical(interval)
                if (current.size == 1) {
                    val owner = current.keys.single()
                    ips.add(manualIps[owner to interval] ?: SavedIpv4Rule("ip-" + ips.size, owner, range))
                }
                else warn(range, current.keys)
            }
            changes.forEach { (id, delta) ->
                val n = current.getOrDefault(id, 0) + delta
                if (n == 0) current.remove(id) else current[id] = n
            }
            start = point
        }
    }
}
