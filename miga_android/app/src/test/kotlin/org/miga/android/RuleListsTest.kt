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

    @Test fun conflictsSkipOnlyIntersection() {
        val plan = RoutePlan(saved)
        assertEquals(3, plan.conflicts.size)
        assertEquals(mapOf("org.example.work" to one.id), plan.apps)
        assertEquals(listOf("9.9.9.1-9.9.9.3", "9.9.9.7-9.9.9.10"), plan.ips.map { it.expression })
        val domains = DomainRuleSet(plan.domains.map { DomainRule(it.id, it.profileId, it.pattern) }, skipConflicts = true)
        assertNull(domains.profileFor("chat.example.org"))
        assertEquals(one.id, domains.profileFor("mail.example.org"))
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
        assertTrue(RoutePlan(onlyApps).noRouteAfterConflicts(true))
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
