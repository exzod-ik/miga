package org.miga.android

internal fun SavedSettings.blockingConflicts(): List<Intersection> =
    if (full.enabled) emptyList() else RoutePlan(this).intersections.filter { it.winner == null }

internal class RulePriorities(val rows: List<Intersection>, list: RuleList? = null) {
    val catalogList = list?.takeIf { it.source.isNotEmpty() && rows.any { row -> row.affects(it.id) } }
    val affectedTab = catalogList?.let { source -> rows.first { it.affects(source.id) }.tab }
}

internal fun RuleList.asLocal(): RuleList = copy(source = "", remoteId = 0, version = 0)

internal fun RoutePlan.priorities(listId: String, first: List<Intersection> = emptyList()): List<Intersection> {
    val related = intersections.filter { row -> row.participants.any { it.list.id == listId } }
    return if (first.isEmpty()) related else (first + related).distinctBy { it.key }
}

internal fun RuleList.visibleRuleTabs() = RouteTab.entries.filter { tab ->
    source.isEmpty() || when (tab) {
        RouteTab.APPS -> apps.isNotEmpty()
        RouteTab.DOMAINS -> domains.isNotEmpty()
        RouteTab.IP -> ips.isNotEmpty()
    }
}

internal fun sharedPriority(values: List<String>, issues: Map<String, List<Intersection>>): List<Intersection> {
    if (values.isEmpty() || values.any { value -> issues[value].orEmpty().none { it.value == value } }) return emptyList()
    val entries = issues.values.flatten().distinctBy { it.key }
    val winner = entries.first().winner?.list?.id
    return if (entries.all { it.winner?.list?.id == winner }) entries else emptyList()
}

internal fun RuleLibrary.applyPriorities(changes: Map<String, String?>): RuleLibrary {
    val updated = choices.toMutableMap()
    changes.forEach { (key, id) -> if (id == null) updated.remove(key) else updated[key] = id }
    return copy(choices = updated)
}

internal class PriorityTable(entries: List<Intersection>) {
    class Server(val id: String, val name: String)
    class Option(val server: Server, val listId: String, val names: String)
    class Row(val entry: Intersection, val options: List<Option>) {
        val winner = options.find { it.server.id == entry.winner?.profile?.id }
        val editable get() = options.size > 1

        fun current(changes: Map<String, String?>): Option? {
            if (entry.key !in changes) return winner
            val id = changes[entry.key] ?: return null
            return options.first { it.listId == id }
        }

        fun choose(server: Server?, changes: MutableMap<String, String?>) {
            if (!editable) return
            if (server == null) {
                if (winner == null) changes.remove(entry.key) else changes[entry.key] = null
                return
            }
            val option = options.find { it.server.id == server.id } ?: return
            if (option == winner) changes.remove(entry.key) else changes[entry.key] = option.listId
        }
    }

    val rows: List<Row>
    val bulk: Map<Server, Int>
    val editable: Boolean

    init {
        val profiles = entries.asSequence().flatMap { it.candidates }.map { it.profile }.distinctBy { it.id }.toList()
        val counts = profiles.groupingBy { it.name.lowercase() }.eachCount()
        val servers = profiles.associate { profile ->
            val name = if (counts[profile.name.lowercase()] == 1) profile.name else "${profile.name} · ${profile.address}"
            profile.id to Server(profile.id, name)
        }
        val byGroup = mutableMapOf<String, List<Option>>()
        rows = entries.map { entry ->
            val options = byGroup.getOrPut(entry.group) {
                entry.candidates.groupBy { it.profile.id }.map { (id, sources) ->
                    Option(servers.getValue(id), sources.first().list.id, sources.joinToString { it.list.name })
                }.sortedBy { it.server.name.lowercase() }
            }
            Row(entry, options)
        }
        editable = rows.any { it.editable }
        bulk = rows.asSequence().filter { it.editable }.flatMap { it.options }.groupingBy { it.server }
            .eachCount().filterValues { it > 1 }
    }

    fun chooseAll(server: Server?, changes: MutableMap<String, String?>) {
        rows.forEach { it.choose(server, changes) }
    }
}
