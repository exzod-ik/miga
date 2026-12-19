package org.miga.android

internal class RuleChoiceKeys(private val saved: SavedSettings) {
    private val inactiveDomains by lazy(LazyThreadSafetyMode.NONE) {
        saved.routeProfiles.filterNot { it.enabled }.flatMap { profile ->
            saved.activeLists(profile.copy(enabled = true)).filter { it.source.isEmpty() }.flatMap { list ->
                list.domains.map { Origin(list, profile, it) }
            }
        }.groupBy { it.value }
    }

    fun resolve(tab: RouteTab, value: String, top: List<Origin>, rules: Collection<Origin>): Pair<String, String> {
        fun groupOf(owners: List<Origin>) = tab.name + ":" + owners.joinToString("|") { it.list.id + "@" + it.profile.id }
        fun choiceKey(group: String) = java.math.BigInteger(1, java.security.MessageDigest.getInstance("SHA-256")
            .digest("$group:$value".toByteArray())).toString(16).padStart(64, '0')
        val group = groupOf(top)
        var key = choiceKey(group)
        if (tab == RouteTab.DOMAINS && top.first().list.source.isEmpty() && saved.library.choices.isNotEmpty() &&
            key !in saved.library.choices && inactiveDomains.isNotEmpty()) {
            val owners = top.toMutableList()
            forEachParentWildcard(value) { owners.addAll(inactiveDomains[it].orEmpty()) }
            if (owners.size > top.size) {
                val fullKey = choiceKey(groupOf(owners.distinctBy { it.list.id }.sortedBy { it.list.id }))
                val selected = saved.library.choices[fullKey]
                if (rules.any { it.list.id == selected && it.value == value }) key = fullKey
            }
        }
        return group to key
    }
}

internal fun List<Origin>.winner(choice: String?): Origin? =
    if (all { it.profile.id == first().profile.id }) first() else find { it.list.id == choice }
