package org.miga.android

import org.miga.core.DomainNames
import org.miga.core.Ipv4Interval

internal fun ruleKey(type: RouteTab, value: String): String = when (type) {
    RouteTab.APPS -> value.trim()
    RouteTab.IP -> Ipv4Interval.canonical(Ipv4Interval.parse(value))
    RouteTab.DOMAINS -> DomainNames.pattern(value)
}

internal fun SavedSettings.ruleTransfers(type: RouteTab, values: Set<String>, target: String): Map<String, String> {
    val keys = values.map { ruleKey(type, it) }.toSet()
    val owners = when (type) {
        RouteTab.APPS -> assignments
        RouteTab.IP -> ipv4Rules.associate { ruleKey(type, it.expression) to it.profileId }
        RouteTab.DOMAINS -> domainRules.associate { ruleKey(type, it.pattern) to it.profileId }
    }
    return owners.filter { (key, owner) -> key in keys && owner != target }
}

internal fun SavedSettings.requireRuleApproval(
    type: RouteTab, values: Set<String>, target: String, approved: Map<String, String>,
) {
    require(ruleTransfers(type, values, target) == approved) {
        "Назначения изменились. Проверьте текущего владельца правила и подтвердите перенос."
    }
}

internal fun SavedSettings.transferDescription(transfers: Map<String, String>, target: String): String {
    val targetName = profiles.first { it.id == target }.name
    return transfers.entries.groupBy({ it.value }, { it.key }).entries.joinToString("\n") { (owner, keys) ->
        val name = profiles.firstOrNull { it.id == owner }?.name.orEmpty()
        keys.joinToString() + " · «" + name + "» → «" + targetName + "»"
    }
}
