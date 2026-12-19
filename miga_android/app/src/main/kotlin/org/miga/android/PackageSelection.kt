package org.miga.android

import org.miga.core.Ipv4Interval

internal data class ExchangeRule(val server: String, val type: RouteTab, val value: String)

internal data class PackageSelection(
    val settings: Boolean = false,
    val servers: Set<String> = emptySet(),
    val routing: Boolean = false,
    val rules: Set<ExchangeRule> = emptySet(),
    val excludedLists: Set<String> = emptySet(),
) {
    fun routes(all: PackageSelection, include: Boolean) = copy(
        routing = include && all.routing, rules = if (include) all.rules else emptySet(), excludedLists = emptySet())

    fun allRulesSelected(all: PackageSelection) = rules == all.rules

    fun allRoutesSelected(all: PackageSelection) = routing == all.routing && allRulesSelected(all)

    fun includes(group: ExportList) = group.key !in excludedLists && rules.containsAll(group.rules)

    fun selectList(groups: List<ExportList>, group: ExportList, include: Boolean): PackageSelection {
        if (include) {
            val combined = rules + group.rules
            val implicit = groups.filter { !includes(it) && combined.containsAll(it.rules) }.map { it.key }
            return copy(rules = combined, excludedLists = (excludedLists + implicit) - group.key)
        }
        val shared = groups.filter { it.key != group.key && includes(it) }.flatMapTo(hashSetOf()) { it.rules }
        return copy(rules = rules - (group.rules - shared), excludedLists = excludedLists + group.key)
    }

    fun selectRules(groups: List<ExportList>, values: Set<ExchangeRule>, include: Boolean): PackageSelection {
        if (!include) return copy(rules = rules - values)
        val affected = groups.filter { group -> group.rules.any { it in values } }.map { it.key }
        return copy(rules = rules + values, excludedLists = excludedLists - affected.toSet())
    }

    val isEmpty get() = !settings && servers.isEmpty() && !routing && rules.isEmpty()
}

internal data class ExportList(val key: String, val label: String, val rules: Set<ExchangeRule>)

internal fun UserPackage.saveSelection(selection: PackageSelection): List<Any> {
    val flags = servers.map { it.id in selection.servers } + selectableRules().map { it in selection.rules }
    return listOf(servers.hashCode(), selection.settings, selection.routing, flags.toBooleanArray(),
        ArrayList(selection.excludedLists))
}

internal fun UserPackage.restoreSelection(saved: List<Any>): PackageSelection {
    val flags = saved[3] as BooleanArray
    val rules = selectableRules()
    if (saved[0] != servers.hashCode() || flags.size != servers.size + rules.size) return PackageSelection()
    return PackageSelection(saved[1] as Boolean, servers.filterIndexed { i, _ -> flags[i] }.mapTo(hashSetOf()) { it.id },
        saved[2] as Boolean, rules.filterIndexed { i, _ -> flags[servers.size + i] }.toSet(),
        (saved[4] as List<*>).filterIsInstance<String>().toSet())
}

internal fun UserPackage.selectableRules(): Set<ExchangeRule> = servers.flatMap { row ->
    val apps = if (platform == "android") row.apps.map { ExchangeRule(row.id, RouteTab.APPS, it) } else emptyList()
    apps + row.domains.map { ExchangeRule(row.id, RouteTab.DOMAINS, it) } +
        row.ipv4.map { ExchangeRule(row.id, RouteTab.IP, it) }
}.toSet()

internal fun UserPackage.allSelected() = PackageSelection(settings != null,
    servers.filterNot { it.routesOnly }.mapTo(HashSet()) { it.id }, routing != null, selectableRules())

internal fun UserPackage.select(selection: PackageSelection): UserPackage {
    val mode = routing.takeIf { selection.routing }
    val rules = selection.rules.groupBy { it.server }
    val rows = servers.mapNotNull { row ->
        val server = !row.routesOnly && row.id in selection.servers
        val selected = rules[row.id].orEmpty().groupBy({ it.type }, { it.value })
        if (!server && selected.isEmpty() && mode?.primary != row.id) return@mapNotNull null
        row.copy(apps = selected[RouteTab.APPS].orEmpty(), domains = selected[RouteTab.DOMAINS].orEmpty(),
            ipv4 = selected[RouteTab.IP].orEmpty(), invitation = row.invitation.takeIf { server }, routesOnly = !server)
    }
    return copy(servers = rows, routing = mode, settings = settings.takeIf { selection.settings })
}

internal class ExportConflict(value: String) : IllegalArgumentException(
    "Для «$value» выберите один сервер в экспорте или разрешите конфликт в списках правил."
)

internal fun UserPackage.withExportPriorities(saved: SavedSettings): UserPackage {
    if (servers.size < 2) return this
    val selected = selectableRules()
    val activeDomains = saved.routeProfiles.flatMap { profile ->
        saved.activeLists(profile).filter { it.source.isEmpty() }.flatMap { list ->
            list.domains.map { ExchangeRule(profile.id, RouteTab.DOMAINS, it) }
        }
    }.filter { it in selected }.groupBy({ it.value }, { it.server })
    val omitted = mutableSetOf<ExchangeRule>()
    for (rule in selected) {
        if (rule.type != RouteTab.DOMAINS || rule.value in activeDomains) continue
        forEachParentWildcard(rule.value) { pattern ->
            if (activeDomains[pattern].orEmpty().any { it != rule.server }) omitted.add(rule)
        }
    }
    val domainOwners = mutableMapOf<String, String>()
    val exceptions = mutableListOf<Pair<ExchangeRule, ExchangeRule>>()
    val cuts = mutableMapOf<String, MutableList<Ipv4Interval>>()
    for (issue in RoutePlan(saved).intersections) {
        val included = issue.participants.filter { it.list.source.isEmpty() }
            .map { ExchangeRule(it.profile.id, issue.tab, it.value) }.filter { it in selected }.distinct()
        if (included.map { it.server }.distinct().size < 2) continue
        if (issue.tab == RouteTab.DOMAINS && included.none { it.value == issue.value }) continue
        val winner = issue.winner?.profile?.id ?: throw ExportConflict(issue.value)
        if (included.none { it.server == winner }) throw ExportConflict(issue.value)
        if (issue.tab == RouteTab.DOMAINS) {
            domainOwners[issue.value] = winner
            val target = ExchangeRule(winner, issue.tab, issue.value)
            if (target !in selected) {
                val parent = included.filter { it.value != issue.value }.maxBy { it.value.length }
                exceptions += target to parent
            }
        }
        for (rule in included.filter { it.server != winner }) {
            if (issue.tab == RouteTab.IP) {
                val interval = Ipv4Interval.parse(issue.value)
                val ranges = cuts.getOrPut(rule.server) { mutableListOf() }
                if (ranges.lastOrNull() != interval) ranges.add(interval)
            } else omitted.add(rule.copy(value = issue.value))
        }
    }
    val extraDomains = exceptions.filter { (target, parent) ->
        (domainOwners[parent.value] ?: parent.server) != target.server
    }.groupBy({ it.first.server }, { it.first.value })
    val rows = servers.mapNotNull { row ->
        val ranges = cuts[row.id]
        val ips = if (ranges == null) row.ipv4 else row.ipv4.flatMap { value ->
            val range = Ipv4Interval.parse(value)
            buildList {
                var start = range.first
                for (cut in ranges) {
                    if (cut.first > range.last) break
                    if (cut.last < start) continue
                    if (start < cut.first) add(Ipv4Interval.canonical(Ipv4Interval(start, cut.first.dec())))
                    start = cut.last.inc()
                }
                if (start <= range.last) add(Ipv4Interval.canonical(Ipv4Interval(start, range.last)))
            }
        }.distinct()
        val apps = row.apps.filterNot { ExchangeRule(row.id, RouteTab.APPS, it) in omitted }
        val domains = row.domains.filterNot { ExchangeRule(row.id, RouteTab.DOMAINS, it) in omitted } +
            extraDomains[row.id].orEmpty()
        if (row.routesOnly && routing?.primary != row.id && apps.isEmpty() && ips.isEmpty() && domains.isEmpty()) null
        else row.copy(apps = apps, domains = domains, ipv4 = ips)
    }
    val apps = hashSetOf<String>()
    val domains = hashSetOf<String>()
    for (row in rows) {
        row.apps.firstOrNull { !apps.add(it) }?.let { throw ExportConflict(it) }
        row.domains.firstOrNull { !domains.add(it) }?.let { throw ExportConflict(it) }
    }
    val ranges = rows.flatMap { row -> row.ipv4.map { Ipv4Interval.parse(it) to row.id } }.sortedBy { it.first.first }
    var previous: Pair<Ipv4Interval, String>? = null
    for (range in ranges) {
        if (previous != null && previous.second != range.second && previous.first.overlaps(range.first))
            throw ExportConflict(Ipv4Interval.canonical(range.first))
        if (previous == null || previous.first.last < range.first.last) previous = range
    }
    return copy(servers = rows)
}

internal fun RuleList.exportRules(rules: List<ExchangeRule>): Set<ExchangeRule> {
    val packages = apps.toHashSet()
    val patterns = domains.toHashSet()
    val intervals = ips.mapTo(HashSet(), Ipv4Interval::parse)
    return rules.filterTo(linkedSetOf()) { rule ->
        when (rule.type) {
            RouteTab.APPS -> rule.value in packages
            RouteTab.DOMAINS -> rule.value in patterns
            RouteTab.IP -> Ipv4Interval.parse(rule.value) in intervals
        }
    }
}

internal fun SavedSettings.exportablePackage(theme: ThemeChoice): UserPackage {
    val apps = assignments.entries.groupBy({ it.value }, { it.key })
    val domains = domainRules.groupBy({ it.profileId }, { it.pattern })
    val ips = ipv4Rules.groupBy({ it.profileId }, { it.expression })
    val local = library.lists.filter { it.source.isEmpty() }
    val rows = profiles.map { profile ->
        val own = local.filter { it.id in library.assignments[profile.id].orEmpty() }
        SharedServer(profile.id, profile.name, profile.address, profile.firstPort, profile.lastPort,
            (apps[profile.id].orEmpty() + own.flatMap { it.apps }).distinct().sorted(),
            (ips[profile.id].orEmpty() + own.flatMap { it.ips }).distinctBy(Ipv4Interval::parse),
            (domains[profile.id].orEmpty() + own.flatMap { it.domains }).distinct(), null)
    }
    val primary = primaryVpnProfile?.id ?: full.profileId ?: activeProfileId
    val mode = primary?.takeIf { id -> rows.any { it.id == id } }?.let { SharedRouting(it, !full.enabled) }
    return UserPackage(rows, "android", mode, settings = SharedAndroidSettings(theme, full.strict))
}
