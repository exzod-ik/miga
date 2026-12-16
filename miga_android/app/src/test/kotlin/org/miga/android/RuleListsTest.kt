package org.miga.android

import org.junit.Assert.*
import org.junit.Test
import org.miga.core.DomainRule
import org.miga.core.DomainRuleSet
import java.util.UUID

class RuleListsTest {
    private fun id() = UUID.randomUUID().toString()
    private val one = ServerProfile(id(), "A", "1.1.1.1", 5100, 5101, id())
    private val two = ServerProfile(id(), "B", "2.2.2.2", 5100, 5101, id())
    private val list = RuleList(name = "Test", apps = listOf("org.example.calls"), domains = listOf("chat.example.org"),
        ips = listOf("9.9.9.4-9.9.9.6"))
    private val library = RuleLibrary(listOf(list)).assign(one.id, list.id, false).assign(two.id, list.id, true)
    private val saved = SavedSettings(profiles = listOf(one, two), activeProfileId = one.id,
        assignments = mapOf("org.example.calls" to one.id, "org.example.work" to one.id),
        ipv4Rules = listOf(SavedIpv4Rule(id(), one.id, "9.9.9.1-9.9.9.10")),
        domainRules = listOf(SavedDomainRule(id(), one.id, "*.example.org")), library = library)

    @Test fun catalogUsesDefaultOnlyWhenNoSourceIsConfigured() {
        assertEquals("https://miga.exzod.dev", RuleCatalog.resolveSource(null))
        assertEquals("https://miga.exzod.dev", RuleCatalog.resolveSource(""))
        assertEquals("https://miga.exzod.dev", RuleCatalog.resolveSource("  "))
        assertEquals("https://example.org/rules", RuleCatalog.resolveSource(" https://example.org/rules "))
        assertFalse(RuleList.validSource(RuleCatalog.resolveSource("http://example.org")))
    }

    @Test fun catalogImportIsUniqueBySourceAndPublication() {
        val original = list.copy(source = "https://example.org/rules", remoteId = 7, version = 1)
        val local = RuleLibrary().store(original).assign(one.id, original.id, true)
        val duplicate = original.copy(id = id(), name = "Renamed", source = "https://EXAMPLE.org:443/rules/", version = 2)
        assertEquals(original, local.localCopy(duplicate.source, duplicate.remoteId))
        assertThrows(IllegalArgumentException::class.java) { local.store(duplicate) }
        val updated = local.store(duplicate.copy(id = original.id))
        assertEquals(2L, updated.lists.single().version)
        assertEquals(local.assignments, updated.assignments)
        assertNull(local.localCopy(original.source, 8))
        assertNull(local.localCopy("https://other.example.org/rules", 7))
        assertNull(local.localCopy("https://example.org/Rules", 7))
        assertNull(local.localCopy("https://example.org:8443/rules", 7))
        assertEquals(duplicate, local.remove(original.id).store(duplicate).lists.single())
    }

    @Test fun appPickerKeepsHiddenRulesAndRestoresOrderAfterUndo() {
        val labels = linkedMapOf("org.alpha" to "Чат", "org.work" to "Почта", "org.games" to "Игры")
        val original = listOf("org.missing", "org.work")
        val packages = labels.keys + original
        val before = original.toSet()
        assertEquals(listOf("org.work", "org.missing", "org.alpha", "org.games"),
            appRuleRows(packages, labels, before, false, ""))
        val found = appRuleRows(packages, labels, before, false, " ЧАТ ")
        assertEquals(listOf("org.alpha"), found)
        val added = changeApps(original, before, found, true)
        assertEquals(3, added.size)
        assertEquals(added, changeApps(original, added, found, true))
        assertEquals(listOf("org.alpha", "org.work", "org.missing"), appRuleRows(packages, labels, added, true, ""))
        val removed = changeApps(original, added, appRuleRows(packages, labels, added, true, "ORG.ALP"), false)
        assertEquals(original, removed.toList())
        val empty = changeApps(original, removed, removed, false)
        assertTrue(appRuleRows(packages, labels, empty, true, "").isEmpty())
        assertEquals(original, changeApps(original, empty, original.reversed(), true).toList())
    }

    @Test fun transferOnlyRemovesSavedValuesOfTheSelectedType() {
        val source = list.copy(domains = list.apps + list.domains)
        val target = RuleList(name = "Target", domains = list.apps)
        val next = library.store(source).edit(target, mapOf((source.id to RouteTab.DOMAINS) to source.domains.toSet()))
        assertEquals(listOf(list, target), next.lists)
        assertEquals(library.assignments, next.assignments)
    }

    @Test fun priorityOverviewShowsEveryServerAndListWithoutSwitchingGroups() {
        val three = one.copy(id = id(), name = "Germany", address = "3.3.3.3", secretRef = id())
        val domains = (1..11).map { "d$it.example.org" }
        val remote = RuleList(name = "Каталог", source = "https://example.org", remoteId = 1, version = 1, domains = domains)
        val first = RuleList(name = "Видео", domains = domains.take(7))
        val second = RuleList(name = "Музыка", domains = domains.drop(7))
        val lib = RuleLibrary(listOf(remote, first, second)).bind(remote.id, one.id, true)
            .bind(first.id, two.id, true).bind(second.id, three.id, true)
        val plan = RoutePlan(SavedSettings(profiles = listOf(one, two, three), activeProfileId = one.id, library = lib))
        val priority = PriorityTable(plan.priorities(remote.id, listOf(plan.intersections.last())))
        assertEquals(domains.last(), priority.rows.first().entry.value)
        assertEquals(11, priority.rows.size)
        assertEquals(7, priority.rows.count { it.winner?.server?.id == two.id && it.winner.names == first.name })
        assertEquals(4, priority.rows.count { it.winner?.server?.id == three.id && it.winner.names == second.name })
        assertFalse(priority.editable)
        assertTrue(priority.bulk.isEmpty())
        val reset = mutableMapOf<String, String?>()
        priority.chooseAll(null, reset)
        assertTrue(reset.isEmpty())
        assertEquals(listOf(RouteTab.DOMAINS), remote.visibleRuleTabs())
        assertEquals(RouteTab.entries, first.visibleRuleTabs())
        val byValue = plan.intersections.groupBy { it.value }
        assertTrue(sharedPriority(domains, byValue).isEmpty())
        assertEquals(7, sharedPriority(first.domains, byValue.filterKeys { it in first.domains }).size)
        assertTrue(sharedPriority(domains, byValue.filterKeys { it in first.domains }).isEmpty())
    }

    @Test fun priorityChangesAreScopedToCompatibleRulesAndCanBeUndone() {
        val three = two.copy(id = id(), address = "3.3.3.3", secretRef = id())
        val first = list.copy(source = "https://example.org", remoteId = 1, version = 1)
        val second = first.copy(id = id(), name = "Second", remoteId = 2)
        val extra = first.copy(id = id(), name = "Extra", remoteId = 3, domains = emptyList())
        val appAndIp = RuleList(name = "Third", apps = first.apps, ips = first.ips, source = first.source, remoteId = 4, version = 1)
        val lib = RuleLibrary(listOf(first, second, extra, appAndIp)).bind(first.id, one.id, true)
            .bind(second.id, two.id, true).bind(extra.id, two.id, true).bind(appAndIp.id, three.id, true)
        val initial = SavedSettings(profiles = listOf(one, two, three), activeProfileId = one.id, library = lib)
        val table = PriorityTable(RoutePlan(initial).priorities(first.id))
        val app = table.rows.single { it.entry.tab == RouteTab.APPS }
        assertEquals(3, app.options.size)
        assertEquals(3, app.options.map { it.server.name }.distinct().size)
        assertTrue(app.options.single { it.server.id == two.id }.names.contains("Extra"))
        val server = table.bulk.keys.single { it.id == three.id }
        assertEquals(2, table.bulk.getValue(server))
        val changes = mutableMapOf<String, String?>()
        table.chooseAll(server, changes)
        assertEquals(2, changes.size)
        val domain = table.rows.single { it.entry.tab == RouteTab.DOMAINS }
        assertNull(domain.current(changes))
        domain.choose(domain.options.single { it.server.id == one.id }.server, changes)
        app.choose(app.options.single { it.server.id == two.id }.server, changes)
        assertEquals(two.id, app.current(changes)?.server?.id)
        val committed = initial.copy(library = lib.applyPriorities(changes))
        val plan = RoutePlan(SettingsCodec.decode(SettingsCodec.encode(committed)))
        assertTrue(plan.conflicts.isEmpty())
        assertEquals(two.id, plan.apps.values.single())
        assertEquals(three.id, plan.ips.single().profileId)
        assertEquals(one.id, plan.domains.single().profileId)
        val reopened = PriorityTable(plan.priorities(first.id))
        val row = reopened.rows.first { it.entry.tab == RouteTab.APPS }
        changes.clear()
        row.choose(row.options.single { it.server.id == one.id }.server, changes)
        row.choose(row.winner!!.server, changes)
        assertTrue(changes.isEmpty())
        row.choose(null, changes)
        assertNull(row.current(changes))
        val partial = committed.copy(library = committed.library.applyPriorities(changes))
        assertEquals(1, RoutePlan(partial).conflicts.size)
        assertEquals(2, partial.library.choices.size)
        reopened.chooseAll(null, changes)
        val reset = committed.copy(library = committed.library.applyPriorities(changes))
        assertEquals(3, RoutePlan(SettingsCodec.decode(SettingsCodec.encode(reset))).conflicts.size)
        assertTrue(reset.library.choices.isEmpty())
        assertEquals(3, committed.library.choices.size)
        table.chooseAll(null, changes)
        assertTrue(changes.isEmpty())
    }

    @Test fun unassignedCheckPersistsWithoutCreatingRoutes() {
        val pending = library.bind(list.id, null, true)
        val original = SavedSettings(profiles = listOf(one, two), activeProfileId = one.id, library = pending)
        val reopened = SettingsCodec.decode(SettingsCodec.encode(original))
        assertEquals(setOf(list.id), reopened.library.enableWhenAssigned)
        assertTrue(RoutePlan(reopened).apps.isEmpty())
        assertTrue(pending.bind(list.id, null, false).enableWhenAssigned.isEmpty())
        assertTrue(pending.remove(list.id).enableWhenAssigned.isEmpty())
        val assigned = pending.bind(list.id, two.id, list.id in pending.enableWhenAssigned)
        assertTrue(assigned.enableWhenAssigned.isEmpty())
        assertEquals(two.id, RoutePlan(reopened.copy(library = assigned)).apps[list.apps.single()])
    }

    @Test fun conflictsBlockUntilResolved() {
        val plan = RoutePlan(saved)
        assertEquals(3, plan.conflicts.size)
        assertEquals(mapOf("org.example.work" to one.id), plan.apps)
        assertEquals(listOf("9.9.9.1-9.9.9.3", "9.9.9.7-9.9.9.10"), plan.ips.map { it.expression })
        val domains = DomainRuleSet(plan.domains.map { DomainRule(it.id, it.profileId, it.pattern) }, skipConflicts = true)
        assertTrue(plan.intersections.all { it.winner == null })
        assertEquals(one.id, domains.profileFor("mail.example.org"))
    }

    @Test fun applyOffersOnlyUnresolvedSplitRulesAndRestoresApplyAfterLastChoice() {
        val draft = saved.unified()
        val conflicts = draft.blockingConflicts()
        assertEquals(3, conflicts.size)
        assertNull(RulePriorities(conflicts).catalogList)
        assertTrue(draft.copy(full = FullPreferences(true, one.id)).blockingConflicts().isEmpty())
        val first = conflicts.first()
        val partial = draft.copy(library = draft.library.applyPriorities(mapOf(first.key to list.id)))
        val remaining = partial.blockingConflicts()
        assertEquals(conflicts.drop(1).map { it.key }, remaining.map { it.key })
        val final = partial.copy(library = partial.library.applyPriorities(remaining.associate { it.key to list.id }))
        assertTrue(final.blockingConflicts().isEmpty())
        val reset = final.copy(library = final.library.applyPriorities(mapOf(first.key to null)))
        assertEquals(first.key, reset.blockingConflicts().single().key)
        assertTrue(draft.library.choices.isEmpty())
    }

    @Test fun convertFromPrioritiesKeepsTheSelectedListAndTabAndWarnsAboutConflicts() {
        val remote = list.copy(source = "https://example.org", remoteId = 9, version = 3)
        val original = saved.unified()
        val draft = original.copy(library = original.library.store(remote))
        val plan = RoutePlan(draft)
        val domain = plan.intersections.single { it.tab == RouteTab.DOMAINS }
        val rows = plan.priorities(remote.id, listOf(domain))
        assertNull(RulePriorities(rows).catalogList)
        assertNull(RulePriorities(rows, domain.winner!!.list).catalogList)
        assertNull(RulePriorities(rows, remote.copy(id = id())).catalogList)
        val request = RulePriorities(rows, remote)
        assertEquals(RouteTab.DOMAINS, request.affectedTab)
        val local = requireNotNull(request.catalogList).asLocal()
        assertEquals(list, local)
        val converted = draft.copy(library = draft.library.store(local))
        assertEquals(original.library, converted.library)
        assertTrue(draft.blockingConflicts().isEmpty())
        assertEquals(3, converted.blockingConflicts().size)
        assertEquals(3, plan.changesTo(RoutePlan(converted)).lines().count { it.endsWith("→ Конфликт") })
    }

    @Test fun unifiedRulesResolveBySourceAndScopedChoice() {
        val combined = saved.unified()
        val own = combined.library.lists.last()
        val remote = list.copy(source = "https://example.org", remoteId = 1, version = 1)
        val automatic = RoutePlan(combined.copy(library = combined.library.store(remote)))
        assertEquals(3, automatic.intersections.size)
        assertTrue(automatic.intersections.all { it.winner?.list == own })
        assertTrue(automatic.conflicts.isEmpty())
        val keys = RoutePlan(combined).intersections.associate { it.key to list.id }
        val decided = combined.copy(library = combined.library.copy(choices = keys))
        val plan = RoutePlan(SettingsCodec.decode(SettingsCodec.encode(decided)))
        assertTrue(plan.conflicts.isEmpty())
        assertEquals(two.id, plan.apps["org.example.calls"])
        val domains = DomainRuleSet(plan.domains.map { DomainRule(it.id, it.profileId, it.pattern) }, true)
        assertEquals(two.id, domains.profileFor("chat.example.org"))
        assertEquals(one.id, domains.profileFor("mail.example.org"))
        assertEquals(listOf(one.id, two.id, one.id), plan.ips.map { it.profileId })
        assertEquals(one.id, RoutePlan(decided.copy(library = decided.library.bind(list.id, two.id, false))).apps["org.example.calls"])
        assertEquals(decided, decided.unified())
    }

    @Test fun migrateAllCategoriesTogetherAndKeepDisabledServerOff() {
        val original = SavedSettings(profiles = listOf(one.copy(enabled = false), two),
            assignments = (1..1000).associate { "org.example.app$it" to one.id },
            domainRules = (1..1000).map { SavedDomainRule(id(), one.id, "host$it.example.org") },
            ipv4Rules = listOf(SavedIpv4Rule(id(), one.id, "9.9.9.9")))
        val migrated = original.unified()
        val list = migrated.library.lists.single()
        assertEquals(2001, list.count)
        assertEquals(true, migrated.library.assignments[one.id]?.get(list.id))
        assertTrue(RoutePlan(migrated).apps.isEmpty())
        assertEquals(migrated, SettingsCodec.decode(SettingsCodec.encode(migrated)))
        assertEquals(1000, RoutePlan(migrated.copy(profiles = listOf(one, two))).apps.size)
        assertEquals(2001, migrated.exportablePackage(ThemeChoice.SYSTEM).selectableRules().size)
    }

    @Test fun roundTripAndActivation() {
        assertEquals(saved, SettingsCodec.decode(SettingsCodec.encode(saved)))
        assertThrows(IllegalArgumentException::class.java) {
            SettingsCodec.encode(saved.copy(library = library.assign(one.id, list.id, true)))
        }
        val disabled = saved.copy(profiles = listOf(one, two.copy(enabled = false)))
        assertTrue(RoutePlan(disabled).conflicts.isEmpty())
        assertEquals(two.id, RoutePlan(saved.copy(library = library.copy(muted = setOf(one.id)))).apps["org.example.calls"])
        assertEquals(library.lists, saved.withoutProfile(two.id).library.lists)
        assertFalse(two.id in saved.withoutProfile(two.id).library.assignments)
    }

    @Test fun newListsAreActiveAndTransfersAreAppliedTogether() {
        val extra = RuleList(name = "Extra", domains = listOf("example.com"))
        val other = RuleList(name = "Other", domains = listOf("example.net"))
        val original = RuleLibrary(listOf(list, extra, other)).assign(two.id, list.id, true)
            .assign(two.id, other.id, true).assign(one.id, other.id, false)
        val ids = original.availableFor(one.id).map { it.id }.toSet()
        assertEquals(setOf(list.id, extra.id), ids)
        val transfers = original.transfersTo(one, saved.profiles, ids)
        assertEquals(mapOf(list.id to two), transfers)
        assertEquals(mapOf(other.id to false), original.assignments[one.id])
        val added = original.activate(one.id, ids, transfers)
        added.validate(saved)
        assertEquals(mapOf(list.id to true, extra.id to true, other.id to false), added.assignments[one.id])
        assertEquals(mapOf(list.id to false, other.id to true), added.assignments[two.id])
        assertTrue(added.availableFor(one.id).isEmpty())
        assertTrue(original.assignments.getValue(two.id).getValue(list.id))
    }

    @Test fun disabledServerKeepsItsStateAndDoesNotTakeActivity() {
        val off = one.copy(enabled = false)
        val original = library.without(one.id)
        val settings = saved.copy(profiles = listOf(off, two), library = original)
        val ids = setOf(list.id)
        val transfers = original.transfersTo(off, settings.profiles, ids)
        assertTrue(transfers.isEmpty())
        val added = settings.copy(library = original.activate(off.id, ids, transfers))
        added.library.validate(added)
        assertFalse(added.profiles.first().enabled)
        assertTrue(added.library.assignments.getValue(off.id).getValue(list.id))
        assertTrue(added.activeLists(off).isEmpty())
        assertTrue(list in added.activeLists(two))
        assertTrue(added.library.transfersTo(two, added.profiles, ids).isEmpty())
    }

    @Test fun removingAssignmentKeepsLocalCopyAndDeletingCopyClearsEveryServer() {
        val removed = library.assign(two.id, list.id, null)
        assertEquals(listOf(list), removed.availableFor(two.id))
        assertTrue(removed.availableFor(one.id).isEmpty())
        assertFalse(two.id in removed.assignments)
        val deleted = saved.copy(library = library.remove(list.id))
        assertTrue(deleted.library.lists.isEmpty())
        assertTrue(deleted.library.assignments.isEmpty())
        assertEquals(saved.manual(one), deleted.manual(one))
        assertEquals(deleted, SettingsCodec.decode(SettingsCodec.encode(deleted)))
    }

    @Test fun allRulesConflictingLeaveNoAppRoute() {
        val onlyApps = saved.copy(assignments = mapOf("org.example.calls" to one.id), ipv4Rules = emptyList(),
            domainRules = emptyList(), library = library.copy(lists = listOf(list.copy(domains = emptyList(), ips = emptyList()))))
        assertTrue(RoutePlan(onlyApps).conflicts.isNotEmpty())
        assertTrue(onlyApps.hasRoutingRules(true))
    }

    @Test fun onlyCommittedCatalogImportsGenerateReceipts() {
        val original = list.copy(source = "https://rules.example.org", remoteId = 42, version = 1)
        val pending = CatalogImports()
        val key = "a".repeat(64)
        pending.stage(original, key)
        pending.discard()
        assertTrue(pending.committed(listOf(original)).isEmpty())
        pending.stage(original, key)
        assertTrue(pending.committed(emptyList()).isEmpty())
        pending.stage(original, key)
        assertTrue(pending.committed(listOf(original.copy(remoteId = 99))).isEmpty())
        pending.stage(original, key)
        assertEquals(listOf(CatalogImports.Receipt(original.source, 42, key)),
            pending.committed(listOf(original.copy(name = "edited"))))
        assertTrue(pending.committed(listOf(original.copy(version = 2))).isEmpty())
        val device = CatalogImports.fingerprint(key, "device")
        assertTrue(CatalogImports.validKey(device))
        assertEquals(device, CatalogImports.fingerprint(key, "device"))
        assertNotEquals(device, CatalogImports.fingerprint(key, "other"))
        assertNotEquals(device, CatalogImports.fingerprint("b".repeat(64), "device"))
    }

    @Test fun catalogRequiresPlatformAndValidRules() {
        val body = """{"lists":[{"id":1,"platform":"android","version":2,"name":"Video","author":"A","apps":["org.example.calls"],"domains":[],"ips":[]}]}"""
        val source = "https://rules.example.org"
        assertEquals(2L, RuleCatalog.parse(source, body, 1).single().list!!.version)
        val key = "a".repeat(64)
        val signed = body.replace("\"id\":1", "\"id\":1,\"importKey\":\"$key\"")
        assertEquals(key, RuleCatalog.parse(source, signed, 1).single().importKey)
        assertNull(RuleCatalog.parse(source, signed, 0).single().importKey)
        assertNull(RuleCatalog.parse(source, body, 1).single().importKey)
        val invalid = body.replace("android", "universal")
        assertThrows(IllegalArgumentException::class.java) { RuleCatalog.parse(source, invalid, 1) }
        val universal = invalid.replace("\"org.example.calls\"", "").replace("\"domains\":[]", "\"domains\":[\"*.example.org\"]")
        assertEquals("universal", RuleCatalog.parse(source, universal, 0).single().platform)
        val imported = RuleCatalog.parse(source, universal, 1).single().list!!
        val firstImport = saved.copy(library = RuleLibrary().store(imported))
        val restored = SettingsCodec.decode(SettingsCodec.encode(firstImport)).library
        val again = RuleCatalog.parse(source, universal, 1).single().list!!
        assertNotEquals(imported.id, again.id)
        assertEquals(imported, restored.localCopy(source, again.remoteId))
        assertThrows(IllegalArgumentException::class.java) { restored.store(again) }
        assertEquals(listOf(imported), restored.lists)
        assertTrue(imported.apps.isEmpty())
        assertEquals(listOf("*.example.org"), imported.domains)
        assertEquals(1L, imported.remoteId)
        assertThrows(IllegalArgumentException::class.java) { RuleCatalog.parse(source, body.replace("android", "windows"), 1) }
        assertThrows(IllegalArgumentException::class.java) { RuleCatalog.parse(source, body.replace("org.example.calls", "bad name"), 1) }
    }
}
