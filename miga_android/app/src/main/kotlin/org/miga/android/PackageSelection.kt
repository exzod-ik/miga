package org.miga.android

internal data class ExchangeRule(val server: String, val type: RouteTab, val value: String)

internal data class PackageSelection(
    val settings: Boolean = false,
    val servers: Set<String> = emptySet(),
    val routing: Boolean = false,
    val rules: Set<ExchangeRule> = emptySet(),
) {
    val isEmpty get() = !settings && servers.isEmpty() && !routing && rules.isEmpty()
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

internal fun SavedSettings.exportablePackage(theme: ThemeChoice): UserPackage {
    val apps = assignments.entries.groupBy({ it.value }, { it.key })
    val domains = domainRules.groupBy({ it.profileId }, { it.pattern })
    val ips = ipv4Rules.groupBy({ it.profileId }, { it.expression })
    val rows = profiles.map { profile ->
        SharedServer(profile.id, profile.name, profile.address, profile.firstPort, profile.lastPort,
            apps[profile.id].orEmpty().sorted(), ips[profile.id].orEmpty(), domains[profile.id].orEmpty(), null)
    }
    val primary = primaryVpnProfile?.id ?: full.profileId ?: activeProfileId
    val mode = primary?.takeIf { id -> rows.any { it.id == id } }?.let { SharedRouting(it, !full.enabled) }
    return UserPackage(rows, "android", mode, settings = SharedAndroidSettings(theme, full.strict))
}
