package org.miga.android

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.asCoroutineDispatcher
import org.junit.Assert.*
import org.junit.Test
import java.util.Base64
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.util.concurrent.Executors

class SettingsRepositoryTest {
    @Test fun exactTransfersAreConfirmedAtomicallyAndSurviveReopen() = runBlocking {
        val store = MemorySettings()
        val secrets = MemorySecrets()
        val repo = SettingsRepository(store, secrets) { false }
        suspend fun add(name: String, host: String) = repo.saveProfile(null, name, host, "12000", "12000",
            InvitationSecret(testInvitation(host))).profiles.last().id
        val a = add("A", "8.8.8.8")
        val b = add("B", "9.9.9.9")
        val app = "org.example.client"
        repo.assignPackage(app, a)
        repo.saveIpv4Rule(null, a, "8.8.9.15/24")
        repo.saveDomainRule(null, a, "BÜCHER.Example.")
        val before = repo.load()
        val ip = "8.8.9.0-8.8.9.255"
        val domain = "xn--bcher-kva.example"
        val cases = mapOf(RouteTab.APPS to app, RouteTab.IP to ip, RouteTab.DOMAINS to domain)
        for ((type, value) in cases) {
            assertThrows(IllegalArgumentException::class.java) { runBlocking {
                repo.editRules(b, type, setOf(value), true)
            } }
            assertEquals(before, repo.load())
        }
        val appApproval = before.ruleTransfers(RouteTab.APPS, setOf(app), b)
        repo.editRules(b, RouteTab.APPS, setOf(app, "org.example.second"), true, appApproval)
        repo.saveIpv4Rule(null, b, ip, before.ruleTransfers(RouteTab.IP, setOf(ip), b))
        repo.saveDomainRule(null, b, domain, before.ruleTransfers(RouteTab.DOMAINS, setOf(domain), b))
        val after = SettingsRepository(store, secrets) { false }.load()
        assertEquals(mapOf(app to b, "org.example.second" to b), after.assignments)
        assertEquals(b, after.ipv4Rules.single().profileId)
        assertEquals(b, after.domainRules.single().profileId)
        assertEquals(before.ipv4Rules.single().id, after.ipv4Rules.single().id)
        assertEquals(before.domainRules.single().id, after.domainRules.single().id)
        assertThrows(IllegalArgumentException::class.java) { runBlocking {
            repo.editRules(b, RouteTab.APPS, setOf(app), true, appApproval)
        } }
        repo.editRules(b, RouteTab.IP, setOf("8.8.9.128/25"), true)
        repo.editRules(b, RouteTab.DOMAINS, setOf("*.xn--bcher-kva.example"), true)
        val overlapping = repo.load()
        assertEquals(2, overlapping.ipv4Rules.size)
        assertEquals(2, overlapping.domainRules.size)
        assertThrows(IllegalArgumentException::class.java) { runBlocking {
            repo.editRules(a, RouteTab.IP, setOf("8.8.9.128/25"), true,
                overlapping.ruleTransfers(RouteTab.IP, setOf("8.8.9.128/25"), a))
        } }
        assertEquals(overlapping, repo.load())
    }

    @Test fun repeatedDeviceImportPreservesPrimaryDraftAndRunningSnapshot() = runBlocking {
        var connected = false
        val repo = SettingsRepository(MemorySettings(), MemorySecrets()) { connected }
        val b = repo.saveProfile(null, "B", "9.9.9.9", "12000", "12000", InvitationSecret(testInvitation("9.9.9.9"))).profiles.single().id
        repo.configureRouting(b, false)
        repo.editRules(b, RouteTab.DOMAINS, setOf("active.example"), true)
        val installed = repo.snapshot(emptySet(), true)
        connected = true
        repo.editRules(b, RouteTab.DOMAINS, setOf("draft.example"), true)
        val request = java.util.UUID.randomUUID().toString()
        suspend fun apply(id: String) = repo.saveProfile(null, "A", "8.8.8.8", "12000", "12000",
            InvitationSecret(testInvitation("8.8.8.8")), firstInvitation = true, deviceRequest = id)
        apply(request)
        val twice = apply(request)
        assertEquals(twice, apply(java.util.UUID.randomUUID().toString()))
        assertEquals(setOf(request, b), twice.profiles.map { it.id }.toSet())
        assertEquals(b, twice.primaryVpnProfile?.id)
        assertEquals(setOf(b), installed.profiles.keys)
        assertFalse(twice.sameRoutes(checkNotNull(installed.source)))
    }

    @Test fun directManagementReadsVisibleAndHiddenInvitationsWithoutChangingRoutes() = runBlocking {
        val repo = SettingsRepository(MemorySettings(), MemorySecrets()) { false }
        val invitation = testInvitation()
        val visible = repo.saveProfile(null, "VPS", "8.8.8.8", "12000", "12000", InvitationSecret(invitation))
        val profile = visible.profiles.single()
        val direct = repo.directAdministrationSession(profile)
        assertEquals(invitation, direct.invitation)
        assertEquals(visible, repo.load())
        val hidden = repo.setRouteVisibility(profile.id, true)
        assertEquals(direct.loginKey, repo.directAdministrationSession(hidden.profiles.single()).loginKey)
        assertThrows(IllegalStateException::class.java) { runBlocking {
            repo.directAdministrationSession(profile.copy(secretRef = "replaced"))
        } }
        assertEquals(hidden, repo.load())
    }

    @Test fun deletingAdminInvitationsPreservesRoutingProfilesAndDraft() = runBlocking {
        val store = MemorySettings()
        val secrets = MemorySecrets()
        val persistent = SettingsRepository(store, secrets) { false }
        suspend fun add(name: String, address: String, hidden: Boolean = false): ServerProfile =
            persistent.saveProfile(null, name, address, "12000", "12000", InvitationSecret(testInvitation(address)),
                deviceRequest = if (hidden) java.util.UUID.randomUUID().toString() else null,
                hiddenAdmin = hidden).profiles.single { it.name == name }

        val route = add("Route", "9.9.9.9")
        val ruled = add("Ruled", "8.8.4.4")
        val admin = add("Admin", "8.8.8.8", hidden = true)
        val live = add("Live", "1.1.1.1", hidden = true)
        persistent.configureRouting(route.id, false)
        persistent.editRules(ruled.id, RouteTab.DOMAINS, setOf("retained.example"), true)
        val list = RuleList(name = "Saved list", apps = listOf("org.example.app"), ips = listOf("9.9.9.4-9.9.9.6")).normalized()
        persistent.changeLists { it.store(list).bind(list.id, ruled.id, true) }
        val before = persistent.setRouteVisibility(ruled.id, true)
        val editor = SettingsEditor(secrets)
        editor.load(store.read())
        val draft = SettingsRepository(editor, editor) { false }
        val edited = draft.renameProfile(route.id, "Pending", route.address)

        val targets = before.profiles.associate { it.id to it.secretRef }
        val committed = persistent.deleteAdministrationInvitations(targets) { it != live.id }
        assertEquals(before.unified().withoutProfile(ruled.id).withoutProfile(admin.id), committed)
        assertEquals(committed, store.read().decode())
        assertTrue(list in committed.library.lists)
        assertTrue(committed.library.lists.any { "retained.example" in it.domains })
        assertFalse(ruled.id in committed.library.assignments)
        assertEquals(edited.unified().withoutProfile(ruled.id).withoutProfile(admin.id),
            editor.removeCommittedProfiles(committed, targets))
        editor.discard()
        assertEquals(committed, editor.read().decode())
        assertThrows(SecretUnavailable::class.java) { runBlocking { secrets.get(admin.secretRef) } }
        assertEquals(testInvitation(route.address), secrets.get(route.secretRef).invitation)
        assertThrows(SecretUnavailable::class.java) { runBlocking { secrets.get(ruled.secretRef) } }
        assertEquals(testInvitation(live.address), secrets.get(live.secretRef).invitation)
    }

    @Test fun removingServerDuringPendingDisconnectKeepsAccessUntilApply() = runBlocking {
        val store = MemorySettings()
        val secrets = MemorySecrets()
        val saved = SettingsRepository(store, secrets) { false }
        val profile = saved.saveProfile(null, "Route", "8.8.8.8", "12000", "12000",
            InvitationSecret(testInvitation("8.8.8.8"))).profiles.single()
        val list = RuleList(name = "Detached", domains = listOf("example.org"))
        val before = saved.changeLists { it.store(list).bind(list.id, profile.id, false) }
        val targets = mapOf(profile.id to profile.secretRef)
        val editor = SettingsEditor(secrets)
        editor.load(store.read())
        val draft = SettingsRepository(editor, editor) { false }
        draft.setRouteVisibility(profile.id, true)
        val committed = saved.deleteAdministrationInvitations(targets) { true }
        assertEquals(before, committed)
        val next = editor.removeCommittedProfiles(committed, targets)
        assertTrue(next.profiles.isEmpty())
        assertEquals(listOf(list), next.library.lists)
        assertTrue(next.library.assignments.isEmpty())
        assertTrue(profile.secretRef in secrets.values)
        editor.discard()
        assertEquals(before, editor.read().decode())
        draft.setRouteVisibility(profile.id, true)
        editor.removeCommittedProfiles(committed, targets)
        saved.applyPackage(editor.changes())
        assertEquals(next, store.read().decode())
        assertTrue(secrets.values.isEmpty())
    }

    @Test fun removingServerBeforeConnectionRetainsListsAndDropsAccessOnlyOnSecondRemoval() = runBlocking {
        val store = MemorySettings()
        val secrets = MemorySecrets()
        val saved = SettingsRepository(store, secrets) { false }
        val profile = saved.saveProfile(null, "Route", "8.8.8.8", "12000", "12000",
            InvitationSecret(testInvitation("8.8.8.8"))).profiles.single()
        val list = RuleList(name = "Retained", apps = listOf("org.example.app"))
        val before = saved.changeLists { it.store(list).bind(list.id, profile.id, true) }
        assertEquals(before, saved.deleteAdministrationInvitations(mapOf(profile.id to profile.secretRef)) { true })
        assertTrue(profile.secretRef in secrets.values)
        val after = saved.deleteConnection(profile.id) { true }
        assertEquals(after, store.read().decode())
        assertTrue(after.profiles.isEmpty() && secrets.values.isEmpty())
        assertEquals(listOf(list), after.library.lists)
        assertTrue(after.library.assignments.isEmpty())
    }

    @Test fun deletedServerDoesNotLoseRulesOrCredentialsOnFailedWrite() = runBlocking {
        val store = MemorySettings()
        val secrets = MemorySecrets()
        val saved = SettingsRepository(store, secrets) { false }
        val profile = saved.saveProfile(null, "Route", "8.8.8.8", "12000", "12000",
            InvitationSecret(testInvitation("8.8.8.8"))).profiles.single()
        val list = RuleList(name = "Retained", domains = listOf("example.org"))
        saved.changeLists { it.store(list).bind(list.id, profile.id, true) }
        val before = saved.setRouteVisibility(profile.id, true)
        val targets = mapOf(profile.id to profile.secretRef)
        assertEquals(before, saved.deleteAdministrationInvitations(mapOf(profile.id to "stale")) { true })
        store.failWrite = true
        assertTrue(runCatching { saved.deleteAdministrationInvitations(targets) { true } }.isFailure)
        assertEquals(before, store.read().decode())
        assertTrue(profile.secretRef in secrets.values)
        store.failWrite = false
        val after = saved.deleteAdministrationInvitations(targets) { true }
        assertTrue(after.profiles.isEmpty() && secrets.values.isEmpty())
        assertEquals(listOf(list), after.library.lists)
        assertTrue(after.library.assignments.isEmpty())
    }

    @Test fun firstRouteCommitsOnlyTheInvitationAndCanReuseHiddenAccess() = runBlocking {
        val store = MemorySettings()
        val secrets = MemorySecrets()
        val persistent = SettingsRepository(store, secrets) { false }
        val hidden = persistent.saveProfile(null, "Admin", "8.8.8.8", "12000", "12000",
            InvitationSecret(testInvitation()), deviceRequest = java.util.UUID.randomUUID().toString(), hiddenAdmin = true)
            .profiles.single()
        val editor = SettingsEditor(secrets)
        editor.load(store.read())
        val draft = SettingsRepository(editor, editor) { false }
        draft.renameProfile(hidden.id, "Pending", hidden.address)
        val restored = persistent.setRouteVisibility(hidden.id, false, commitFirst = true)
        val merged = editor.addCommittedProfile(restored, hidden.id)
        assertEquals("Pending", merged.routeProfiles.single().name)
        assertEquals("Admin", persistent.load().routeProfiles.single().name)
        assertEquals(hidden.secretRef, merged.primaryVpnProfile?.secretRef)
        assertTrue(merged.full.enabled && restored.full.enabled && editor.hasChanges)
        persistent.setRouteVisibility(hidden.id, true)
        val first = persistent.saveProfile(null, "VPN", "9.9.9.9", "12000", "12000",
            InvitationSecret(testInvitation("9.9.9.9")), commitFirst = true)
        assertEquals(first.routeProfiles.single().id, persistent.load().full.profileId)
        assertTrue(first.full.enabled)
        assertTrue(runCatching { persistent.setRouteVisibility(hidden.id, false, commitFirst = true) }.isFailure)
    }

    @Test fun hiddenAdminCommitPreservesDraftAndRestoresSameRulesAndSecret() = runBlocking {
        val store = MemorySettings()
        val secrets = MemorySecrets()
        var running = false
        val persistent = SettingsRepository(store, secrets) { running }
        val normal = persistent.saveProfile(null, "Regular", "9.9.9.9", "12000", "12000",
            InvitationSecret(testInvitation("9.9.9.9"))).profiles.single().id
        persistent.configureRouting(normal, true)
        val editor = SettingsEditor(secrets)
        editor.load(store.read())
        val draft = SettingsRepository(editor, editor) { false }
        draft.renameProfile(normal, "Pending", "9.9.9.9")
        running = true

        val request = java.util.UUID.randomUUID().toString()
        suspend fun saveAdmin() = persistent.saveProfile(null, "Admin", "8.8.8.8", "12000", "12000",
            InvitationSecret(testInvitation()), deviceRequest = request, hiddenAdmin = true)
        val committed = saveAdmin()
        assertEquals(committed, saveAdmin())
        val admin = committed.vpnProfiles.single { it.hiddenFromRoutes }
        val merged = editor.addCommittedProfile(committed, request)
        assertEquals(request, admin.id)
        assertFalse(admin.enabled)
        assertEquals("Pending", merged.routeProfiles.single().name)
        assertEquals("Regular", committed.routeProfiles.single().name)
        assertEquals(setOf(normal), persistent.snapshot(emptySet(), true).profiles.keys)
        assertEquals(normal, committed.primaryVpnProfile?.id)
        assertTrue(editor.hasChanges)

        draft.setRouteVisibility(admin.id, false)
        draft.configureRouting(normal, false)
        draft.editRules(normal, RouteTab.DOMAINS, setOf("normal.example"), true)
        draft.editRules(admin.id, RouteTab.APPS, setOf("org.example.admin"), true)
        draft.editRules(admin.id, RouteTab.IP, setOf("8.8.4.4"), true)
        draft.editRules(admin.id, RouteTab.DOMAINS, setOf("admin.example"), true)
        draft.configureRouting(admin.id, true)
        val hidden = draft.setRouteVisibility(admin.id, true)
        assertEquals(normal, hidden.primaryVpnProfile?.id)
        val split = draft.configureRouting(normal, false)
        val snapshot = draft.snapshot(setOf("org.example.admin"), true, split)
        assertEquals(setOf(normal), snapshot.profiles.keys)
        assertTrue(snapshot.assignments.isEmpty())
        assertEquals(admin.id, hidden.assignments["org.example.admin"])
        assertEquals(admin.id, hidden.ipv4Rules.single().profileId)
        assertTrue(hidden.domainRules.any { it.profileId == admin.id })
        val restored = draft.setRouteVisibility(admin.id, false)
        assertEquals(admin.copy(enabled = true, hiddenFromRoutes = false),
            restored.vpnProfiles.single { it.id == admin.id })
        assertEquals(setOf(normal, admin.id), draft.snapshot(setOf("org.example.admin"), true).profiles.keys)
        assertEquals(testInvitation(), draft.exportInvitation(admin.id))
    }

    @Test fun homeSelectionAndBulkRulesPersistAtomically() = runBlocking {
        val store = MemorySettings()
        var connected = false
        val repository = SettingsRepository(store, MemorySecrets()) { connected }
        suspend fun add(name: String, host: String) = repository.saveProfile(null, name, host, "12000", "12000",
            InvitationSecret(testInvitation(host, 12000, 12000))).profiles.last().id
        val first = add("A", "8.8.8.8")
        val second = add("B", "9.9.9.9")
        repository.configureRouting(second, true)
        assertEquals(second, repository.load().primaryVpnProfile?.id)
        assertEquals(setOf(second), repository.snapshot(emptySet(), true).profiles.keys)
        repository.configureRouting(second, false)
        repository.editRules(first, RouteTab.DOMAINS, setOf("one.example", "two.example"), true)
        repository.editRules(second, RouteTab.DOMAINS, setOf("three.example"), true)
        repository.editRules(first, RouteTab.APPS, setOf("org.example.one", "org.example.two"), true)
        repository.editRules(first, RouteTab.IP, setOf("4.4.4.4", "8.8.4.4"), true)
        val before = repository.load()
        assertThrows(Exception::class.java) { runBlocking {
            repository.editRules(first, RouteTab.IP, setOf("1.1.1.1", "bad"), true)
        } }
        assertEquals(before, repository.load())
        repository.editRules(first, RouteTab.DOMAINS, setOf("one.example", "three.example"), false)
        assertEquals(setOf("two.example","three.example"), repository.load().domainRules.map { it.pattern }.toSet())
        val modified = repository.load()
        assertEquals(before.ipv4Rules, modified.ipv4Rules)
        assertEquals(before.assignments, modified.assignments)
        connected = true
        assertThrows(IllegalStateException::class.java) { runBlocking { repository.configureRouting(first, true) } }
        assertEquals(modified, repository.load())
        val placeholder = modified.profiles.last().copy(requiresInvitation = true)
        val filtered = modified.copy(profiles = listOf(placeholder, modified.profiles.first()))
        assertEquals(listOf(first), filtered.vpnProfiles.map { it.id })
        assertEquals(first, filtered.primaryVpnProfile?.id)
    }

    @Test fun sharedUidRequiresEveryInstalledMemberOnOneProfile() {
        val installed = mapOf("one" to 1, "two" to 1, "three" to 2)
        assertEquals(mapOf(1 to "A"), assignedUidProfiles(mapOf("one" to "A", "two" to "A"), installed))
        assertEquals(mapOf(1 to null), assignedUidProfiles(mapOf("one" to "A"), installed))
        assertEquals(mapOf(1 to null, 2 to "B"), assignedUidProfiles(mapOf("one" to "A", "two" to "B", "three" to "B"), installed))
    }

    @Test fun missingPackagesRemainInDraftAndCannotExpandAnEmptyAllowlist() = runBlocking {
        val repo = SettingsRepository(MemorySettings(), MemorySecrets()) { false }
        val profile = repo.saveProfile(null, "A", "8.8.8.8", "12000", "12000",
            InvitationSecret(testInvitation("8.8.8.8", 12000, 12000))).profiles.single()
        repo.assignPackage("org.example.present", profile.id)
        repo.assignPackage("org.example.missing", profile.id)
        val available = setOf("org.example.present")
        assertEquals(available, repo.snapshot(available, true).packages)
        assertThrows(IllegalArgumentException::class.java) { runBlocking { repo.snapshot(emptySet(), true) } }
        repo.saveDomainRule(null, profile.id, "example.org")
        val combined = repo.snapshot(available, true)
        assertEquals(available, combined.packages)
        assertEquals(1, combined.domainRules.size)
        assertEquals(2, repo.load().assignments.size)
    }

    @Test fun nativeAvailabilitySelectsCombinedCaptureRegardlessOfSavedMode() = runBlocking {
        val store = MemorySettings()
        val repository = SettingsRepository(store, MemorySecrets()) { false }
        val profile = repository.saveProfile(null, "One", "8.8.8.8", "12000", "12000", InvitationSecret(testInvitation("8.8.8.8", 12000, 12000))).profiles.single()
        repository.assignPackage("org.example.app", profile.id)
        repository.saveIpv4Rule(null, profile.id, "9.9.9.0/24")
        repository.saveDomainRule(null, profile.id, "example.org")
        val public = repository.snapshot(setOf("org.example.app"), true)
        assertEquals(CaptureMode.PUBLIC_IPV4_RULES, public.captureMode)
        assertEquals(1, public.ipv4Rules.size)
        assertEquals(1, public.domainRules.size)
        val assigned = repository.snapshot(setOf("org.example.app"), false)
        assertEquals(CaptureMode.ASSIGNED_APPS, assigned.captureMode)
        assertTrue(assigned.ipv4Rules.isEmpty())
        assertTrue(assigned.domainRules.isEmpty())
        assertEquals(CaptureMode.ASSIGNED_APPS, repository.load().captureMode)
        store.value = SettingsCodec.encode(repository.load().copy(captureMode = CaptureMode.PUBLIC_IPV4_RULES))
        assertEquals(CaptureMode.ASSIGNED_APPS,
            repository.snapshot(setOf("org.example.app"), false).captureMode)
        assertEquals(CaptureMode.PUBLIC_IPV4_RULES,
            repository.snapshot(setOf("org.example.app"), true).captureMode)
    }

    @Test fun fullModeUsesOnlySelectedProfileAndPreservesSplitRules() = runBlocking {
        val store = MemorySettings()
        val repository = SettingsRepository(store, MemorySecrets()) { false }
        suspend fun add(name: String, ip: String) = repository.saveProfile(null, name, ip, "12000", "12000",
            InvitationSecret(testInvitation(ip, 12000, 12000))).profiles.last().id
        val first = add("One", "8.8.8.8")
        val second = add("Two", "9.9.9.9")
        val apps = setOf("org.example.app")
        repository.assignPackage(apps.single(), first)
        repository.saveIpv4Rule(null, first, "4.4.4.0/24")
        repository.saveDomainRule(null, first, "example.org")
        val split = repository.snapshot(apps, true)
        val legacyDocument = store.value
        repository.setFullMode(true)
        repository.setFullProfile(second)
        assertFalse(repository.snapshot(emptySet(), false).strictFullMode)
        repository.setStrictFullMode(true)
        val full = repository.snapshot(emptySet(), false)
        assertEquals(CaptureMode.FULL_PUBLIC_IPV4, full.captureMode)
        assertEquals(setOf(second), full.profiles.keys)
        assertTrue(full.packages.isEmpty() && full.domainRules.isEmpty() && full.ipv4Rules.isEmpty())
        assertTrue(full.strictFullMode)
        assertEquals(legacyDocument, store.value)
        assertFalse(SettingsCodec.decode(store.value).full.enabled)
        repository.setFullMode(false)
        val restored = repository.snapshot(apps, true)
        assertEquals(split.assignments, restored.assignments)
        assertEquals(split.ipv4Rules, restored.ipv4Rules)
        assertEquals(split.domainRules, restored.domainRules)
        repository.setFullMode(true)
        assertEquals(second, repository.snapshot(emptySet(), true).profiles.keys.single())
    }

    @Test fun newFullModeWorksWithoutRulesAndHandlesChangesFromOldApk() = runBlocking {
        val store = MemorySettings()
        val secrets = MemorySecrets()
        val repository = SettingsRepository(store, secrets) { false }
        repository.setFullMode(true)
        val id = repository.saveProfile(null, "One", "8.8.8.8", "12000", "12000",
            InvitationSecret(testInvitation("8.8.8.8", 12000, 12000))).profiles.single().id
        assertEquals(setOf(id), repository.snapshot(emptySet(), false).profiles.keys)
        val legacy = SettingsCodec.decode(store.value)
        store.value = SettingsCodec.encode(legacy.copy(assignments = mapOf("org.example.app" to id)))
        val reopened = SettingsRepository(store, secrets) { false }
        assertTrue(reopened.snapshot(emptySet(), false).assignments.isEmpty())
        reopened.setFullMode(false)
        assertEquals(id, reopened.snapshot(setOf("org.example.app"), false).assignments["org.example.app"])
        reopened.setFullMode(true)
        store.value = SettingsCodec.encode(SavedSettings())
        assertNull(reopened.load().full.profileId)
        assertThrows(IllegalArgumentException::class.java) { runBlocking { reopened.snapshot(emptySet(), false) } }
        Unit
    }

    @Test fun publicModeDoesNotRequireAssignedAppsButAssignedModeDoes() = runBlocking {
        val store = MemorySettings()
        val repository = SettingsRepository(store, MemorySecrets()) { false }
        val profile = repository.saveProfile(null, "One", "8.8.8.8", "12000", "12000", InvitationSecret(testInvitation("8.8.8.8", 12000, 12000))).profiles.single()
        repository.saveIpv4Rule(null, profile.id, "9.9.9.0/24")
        assertEquals(CaptureMode.PUBLIC_IPV4_RULES, repository.snapshot(emptySet(), true).captureMode)
        assertThrows(IllegalArgumentException::class.java) {
            runBlocking { repository.snapshot(emptySet(), false) }
        }
        Unit
    }

    @Test fun appOnlyRoutingExcludesUnassignedPackagesEvenWithNativeAndLegacyPublicMode() = runBlocking {
        val store = MemorySettings()
        val repository = SettingsRepository(store, MemorySecrets()) { false }
        val profile = repository.saveProfile(null, "One", "8.8.8.8", "12000", "12000", InvitationSecret(testInvitation("8.8.8.8", 12000, 12000))).profiles.single()
        repository.assignPackage("org.example.app", profile.id)
        store.value = SettingsCodec.encode(repository.load().copy(captureMode = CaptureMode.PUBLIC_IPV4_RULES))
        val session = repository.snapshot(setOf("org.example.app", "com.carshering"), true)
        assertEquals(CaptureMode.ASSIGNED_APPS, session.captureMode)
        assertEquals(setOf("org.example.app"), session.packages)
        assertEquals(profile.id, session.assignments["org.example.app"])
        assertTrue(session.ipv4Rules.isEmpty())
        assertTrue(session.domainRules.isEmpty())
    }




    private class MemorySettings : SettingsStore {
        var value: String? = null
        var failWrite = false
        var beforeRead: (suspend () -> Unit)? = null
        var afterCommit: (suspend () -> Unit)? = null
        override suspend fun read(): StoredSettings {
            beforeRead?.invoke()
            return StoredSettings(value, preferences)
        }
        var preferences = FullPreferences()
        override suspend fun write(document: String, full: FullPreferences) {
            if (failWrite) error("simulated write failure")
            this.value = document
            preferences = full
            afterCommit?.invoke()
        }
    }
    private class MemorySecrets : SecretStore {
        val values = mutableMapOf<String, InvitationSecret>()
        var afterPut: (suspend () -> Unit)? = null
        override suspend fun put(ref: String, keys: InvitationSecret) {
            values[ref] = keys
            afterPut?.invoke()
        }
        override suspend fun get(ref: String): InvitationSecret = values[ref] ?: throw SecretUnavailable()
        override suspend fun delete(ref: String) { values.remove(ref) }
    }
    private val keys = InvitationSecret(testInvitation())



    @Test fun domainOnlyProfilePersistsAndCannotBeDeleted() = runBlocking {
        val settings = MemorySettings()
        val repository = SettingsRepository(settings, MemorySecrets()) { false }
        val profile = repository.saveProfile(null, "One", "8.8.8.8", "12000", "12000", InvitationSecret(testInvitation("8.8.8.8", 12000, 12000))).profiles.single()
        val rule = repository.saveDomainRule(null, profile.id, "*.B\u00dcCHER.Example.").domainRules.single()
        assertEquals("*.xn--bcher-kva.example", rule.pattern)
        assertEquals(profile.id, repository.load().dnsProfileId)
        assertThrows(IllegalArgumentException::class.java) { runBlocking { repository.deleteProfile(profile.id) } }
        assertEquals(rule, SettingsCodec.decode(settings.value).domainRules.single())
        assertEquals(CaptureMode.ASSIGNED_APPS, repository.load().captureMode)
        assertEquals(1, repository.snapshot(emptySet(), true).domainRules.size)
    }



    @Test fun ipOnlyProfileRulesPersistAndCannotBeDeleted() = runBlocking {
        val settings = MemorySettings()
        val repository = SettingsRepository(settings, MemorySecrets()) { false }
        val first = repository.saveProfile(null, "One", "8.8.8.8", "12000", "12000", InvitationSecret(testInvitation("8.8.8.8", 12000, 12000))).profiles.single()
        val second = repository.saveProfile(null, "Two", "9.9.9.9", "2000", "2000", InvitationSecret(testInvitation("9.9.9.9", 2000, 2000))).profiles.last()
        val rule = repository.saveIpv4Rule(null, second.id, "8.8.9.5/23").ipv4Rules.single()
        assertEquals("8.8.8.0/23", rule.expression)
        assertEquals(rule, repository.load().ipv4Rules.single())
        assertEquals(first.secretRef, repository.load().profiles.first().secretRef)
        assertEquals(second.secretRef, repository.load().profiles.last().secretRef)
        assertThrows(IllegalArgumentException::class.java) { runBlocking { repository.deleteProfile(second.id) } }
        assertThrows(SettingsCorrupt::class.java) {
            runBlocking { repository.saveIpv4Rule(null, first.id, "8.8.9.255") }
        }
        assertEquals(second.id, repository.selectDnsProfile(second.id).dnsProfileId)
        repository.assignPackage("org.example.app", first.id)
        assertEquals(setOf(first.id), repository.snapshot(setOf("org.example.app"), false).profiles.keys)
        val publicSnapshot = repository.snapshot(setOf("org.example.app"), true)
        assertEquals(CaptureMode.PUBLIC_IPV4_RULES, publicSnapshot.captureMode)
        assertEquals(rule.id, publicSnapshot.ipv4Rules.single().id)
        repository.assignPackage("org.example.app", null)
        assertEquals(setOf(second.id), repository.snapshot(emptySet(), true).profiles.keys)
        repository.deleteIpv4Rule(rule.id)
        assertEquals(first.id, repository.deleteProfile(second.id).activeProfileId)
    }

    @Test fun saveLoadEditSelectAndDeleteKeepIds() = runBlocking {
        val settings = MemorySettings()
        val secrets = MemorySecrets()
        val repository = SettingsRepository(settings, secrets) { false }
        val first = repository.saveProfile(null, "One", "8.8.8.8", "12000", "12001", InvitationSecret(testInvitation("8.8.8.8", 12000, 12001))).profiles.single()
        val second = repository.saveProfile(null, "Two", "1.1.1.1", "2000", "2001", InvitationSecret(testInvitation("1.1.1.1", 2000, 2001))).profiles.last()
        assertEquals(first.id, repository.load().activeProfileId)
        assertEquals(first.id, repository.saveProfile(first.id, "Renamed", "8.8.4.4", "12000", "12002", InvitationSecret(testInvitation("8.8.4.4", 12000, 12002))).profiles.first().id)
        assertEquals(second.id, repository.selectProfile(second.id).activeProfileId)
        assertEquals(first.id, repository.deleteProfile(second.id).activeProfileId)
        assertEquals("Renamed", repository.load().profiles.single().name)
        assertEquals(1, secrets.values.size)
        assertFalse(settings.value!!.contains("Renamed")) // document is encoded, and never contains keys
        assertFalse(settings.value!!.contains(keys.invitation))
    }

    @Test fun renameKeepsEndpointAndSecretWithoutSshSettings() = runBlocking {
        val secrets = MemorySecrets()
        val repository = SettingsRepository(MemorySettings(), secrets) { false }
        val original = repository.saveProfile(null, "One", "8.8.8.8", "2000", "2001", InvitationSecret(testInvitation("8.8.8.8", 2000, 2001))).profiles.single()
        val renamed = repository.renameProfile(original.id, "New name", "008.008.008.008").profiles.single()
        assertEquals(original.copy(name = "New name"), renamed)
        assertEquals(setOf(original.secretRef), secrets.values.keys)
        assertThrows(IllegalArgumentException::class.java) {
            runBlocking { repository.renameProfile(original.id, "Wrong address", "8.8.4.4") }
        }
        assertEquals(renamed, repository.load().profiles.single())
    }

    @Test fun writeFailureRollsBackNewSecretAndOldConfiguration() = runBlocking {
        val settings = MemorySettings()
        val secrets = MemorySecrets()
        val repository = SettingsRepository(settings, secrets) { false }
        val old = repository.saveProfile(null, "One", "8.8.8.8", "12000", "12000", InvitationSecret(testInvitation("8.8.8.8", 12000, 12000)))
        val before = settings.value
        settings.failWrite = true
        assertThrows(IllegalStateException::class.java) {
            runBlocking { repository.saveProfile(old.profiles.single().id, "Changed", "8.8.4.4", "12000", "12000", InvitationSecret(testInvitation("8.8.4.4", 12000, 12000))) }
        }
        assertEquals(before, settings.value)
        assertTrue(old.profiles.single().secretRef in secrets.values)
        assertTrue(secrets.values.keys.containsAll(repository.load().profiles.map { it.secretRef }))
    }

    @Test fun damagedAndFutureSchemaAreNotOverwritten() = runBlocking {
        val settings = MemorySettings()
        val repository = SettingsRepository(settings, MemorySecrets()) { false }
        settings.value = "!not base64!"
        assertThrows(SettingsCorrupt::class.java) { runBlocking { repository.load() } }
        assertEquals("!not base64!", settings.value)
        settings.value = Base64.getEncoder().encodeToString(byteArrayOf(0, 0, 0, 2))
        assertThrows(SettingsCorrupt::class.java) { runBlocking { repository.load() } }
        assertNotNull(settings.value)
    }

    @Test fun keysAndSelectionMustBeValid() = runBlocking {
        val settings = MemorySettings()
        val secrets = MemorySecrets()
        val repository = SettingsRepository(settings, secrets) { false }
        val saved = repository.saveProfile(null, "One", "8.8.8.8", "12000", "12000", InvitationSecret(testInvitation("8.8.8.8", 12000, 12000)))
        assertThrows(IllegalArgumentException::class.java) { runBlocking { repository.snapshot(setOf("org.example.app"), false) } }
        repository.togglePackage("org.example.app")
        assertThrows(IllegalArgumentException::class.java) { runBlocking { repository.snapshot(emptySet(), false) } }
        val snapshot = repository.snapshot(setOf("org.example.app"), false)
        assertEquals("8.8.8.8", snapshot.serverAddress)
        assertEquals(setOf("org.example.app"), snapshot.packages)
        assertEquals(keys.invitation, snapshot.profiles.values.first().invitation)
        secrets.values.clear() // Testable boundary: lost key, not an Android Keystore test.
        assertThrows(SecretUnavailable::class.java) { runBlocking { repository.snapshot(setOf("org.example.app"), false) } }
        assertEquals(saved.profiles.single().id, repository.load().activeProfileId)
    }

    @Test fun draftSurvivesReopenAndModeChangeUsesOnlyAppliedRules() = runBlocking {
        val store = MemorySettings()
        val secrets = MemorySecrets()
        var running = false
        val repo = SettingsRepository(store, secrets) { running }
        val id = repo.saveProfile(null, "QA", "8.8.8.8", "12000", "12000",
            InvitationSecret(testInvitation())).profiles.single().id
        repo.editRules(id, RouteTab.IP, setOf("9.9.9.0/24"), true)
        val live = requireNotNull(repo.snapshot(emptySet(), true).source)
        running = true
        repo.editRules(id, RouteTab.DOMAINS, setOf("sample.example"), true)
        val reopened = SettingsRepository(store, secrets) { running }
        val draft = reopened.load()
        assertFalse(draft.sameRoutes(live))
        val modeOnly = draft.withRoutesFrom(live).copy(full = FullPreferences(true, id))
        val switched = requireNotNull(reopened.snapshot(emptySet(), true, modeOnly).source)
        assertTrue(switched.sameRoutes(live))
        assertEquals(draft, reopened.load())
        reopened.editRules(id, RouteTab.DOMAINS, setOf("sample.example"), false)
        reopened.editRules(id, RouteTab.IP, setOf("9.9.9.0/24"), false)
        reopened.editRules(id, RouteTab.IP, setOf("9.9.9.0-9.9.9.255","9.9.9.0/24"), true)
        assertEquals(1, reopened.load().ipv4Rules.size)
        assertTrue(reopened.load().sameRoutes(live))
        assertThrows(IllegalArgumentException::class.java) { runBlocking {
            reopened.editRules(id, RouteTab.APPS, setOf("browser.exe","org.example.valid"), true)
        } }
        assertTrue(reopened.load().assignments.isEmpty())
    }

    @Test fun localRemovalCascadesOnlyTheChosenIDAndRespectsLiveUse() = runBlocking {
        val store = MemorySettings()
        var live = false
        val repo = SettingsRepository(store, MemorySecrets()) { live }
        suspend fun add(name: String, address: String) = repo.saveProfile(null, name, address, "12000", "12000",
            InvitationSecret(testInvitation(address))).profiles.last().id
        val a = add("Same", "8.8.8.8")
        val b = add("Same", "9.9.9.9")
        repo.editRules(a, RouteTab.DOMAINS, setOf("keep.example"), true)
        val session = repo.snapshot(emptySet(), true)
        live = true
        repo.editRules(b, RouteTab.DOMAINS, setOf("remove.example"), true)
        repo.editRules(b, RouteTab.IP, setOf("4.4.4.4"), true)
        repo.editRules(b, RouteTab.APPS, setOf("org.example.one"), true)
        assertThrows(IllegalStateException::class.java) { runBlocking { repo.deleteConnection(a) { a !in session.profiles } } }
        val remaining = repo.deleteConnection(b) { b !in session.profiles }
        assertEquals(a, remaining.profiles.single().id)
        assertEquals("keep.example", remaining.domainRules.single().pattern)
        assertTrue(remaining.ipv4Rules.isEmpty() && remaining.assignments.isEmpty())
        assertTrue(remaining.sameRoutes(requireNotNull(session.withoutUnusedProfile(b).source)))
        live = false
        assertTrue(repo.deleteConnection(a) { false }.profiles.isEmpty())
    }

    @Test fun activeSessionBlocksProfileAndLegacyMutations() = runBlocking {
        val settings = MemorySettings()
        val secrets = MemorySecrets()
        var active = false
        val repository = SettingsRepository(settings, secrets) { active }
        val profile = repository.saveProfile(null, "One", "8.8.8.8", "12000", "12000", InvitationSecret(testInvitation("8.8.8.8", 12000, 12000))).profiles.single()
        active = true
        assertThrows(IllegalStateException::class.java) { runBlocking { repository.saveProfile(profile.id, "Edit", "8.8.8.8", "12000", "12000", null) } }
        assertThrows(IllegalStateException::class.java) { runBlocking { repository.deleteProfile(profile.id) } }
        assertThrows(IllegalStateException::class.java) { runBlocking { repository.selectProfile(profile.id) } }
        assertThrows(IllegalStateException::class.java) { runBlocking { repository.togglePackage("org.example.app") } }
        Unit
    }

    @Test fun cancellationBeforeWriteLeavesOldStateAndNoNewKey() = runBlocking {
        val settings = MemorySettings()
        val secrets = MemorySecrets()
        val repository = SettingsRepository(settings, secrets) { false }
        val reading = CompletableDeferred<Unit>()
        val continueRead = CompletableDeferred<Unit>()
        settings.beforeRead = { reading.complete(Unit); continueRead.await() }
        val operation = async { repository.saveProfile(null, "New", "8.8.8.8", "12000", "12000", InvitationSecret(testInvitation("8.8.8.8", 12000, 12000))) }
        withTimeout(3000) { reading.await() }
        operation.cancel()
        continueRead.complete(Unit)
        operation.join()
        assertTrue(operation.isCancelled)
        assertNull(settings.value)
        assertTrue(secrets.values.isEmpty())
    }

    @Test fun cancellationAfterCommitKeepsReferencedNewKey() = runBlocking {
        val settings = MemorySettings()
        val secrets = MemorySecrets()
        val repository = SettingsRepository(settings, secrets) { false }
        val committed = CompletableDeferred<Unit>()
        val acknowledge = CompletableDeferred<Unit>()
        settings.afterCommit = { committed.complete(Unit); acknowledge.await() }
        val operation = async { repository.saveProfile(null, "New", "8.8.8.8", "12000", "12000", InvitationSecret(testInvitation("8.8.8.8", 12000, 12000))) }
        withTimeout(3000) { committed.await() }
        operation.cancel()
        acknowledge.complete(Unit)
        operation.join()
        assertTrue(operation.isCancelled)
        val saved = repository.load()
        assertEquals(1, saved.profiles.size)
        assertTrue(saved.profiles.single().secretRef in secrets.values)
    }

    @Test fun cancellationDuringReplacementPreservesCommittedKey() = runBlocking {
        val settings = MemorySettings()
        val secrets = MemorySecrets()
        val repository = SettingsRepository(settings, secrets) { false }
        val previous = repository.saveProfile(null, "Old", "8.8.8.8", "12000", "12000", InvitationSecret(testInvitation("8.8.8.8", 12000, 12000))).profiles.single()
        val putDone = CompletableDeferred<Unit>()
        val continuePut = CompletableDeferred<Unit>()
        secrets.afterPut = { putDone.complete(Unit); continuePut.await() }
        val operation = async { repository.saveProfile(previous.id, "New", "8.8.4.4", "12000", "12000", InvitationSecret(testInvitation("8.8.4.4", 12000, 12000))) }
        withTimeout(3000) { putDone.await() }
        assertEquals(previous.secretRef, SettingsCodec.decode(settings.value).profiles.single().secretRef)
        assertTrue(previous.secretRef in secrets.values)
        operation.cancel()
        continuePut.complete(Unit)
        operation.join()
        val current = repository.load().profiles.single()
        assertEquals(previous.id, current.id)
        assertTrue(current.secretRef in secrets.values)
    }

    @Test fun cancellationDuringDeleteCannotLeaveReferencedKeyDeleted() = runBlocking {
        val settings = MemorySettings()
        val secrets = MemorySecrets()
        val repository = SettingsRepository(settings, secrets) { false }
        val profile = repository.saveProfile(null, "Old", "8.8.8.8", "12000", "12000", InvitationSecret(testInvitation("8.8.8.8", 12000, 12000))).profiles.single()
        val committed = CompletableDeferred<Unit>()
        val acknowledge = CompletableDeferred<Unit>()
        settings.afterCommit = { committed.complete(Unit); acknowledge.await() }
        val operation = async { repository.deleteProfile(profile.id) }
        withTimeout(3000) { committed.await() }
        operation.cancel()
        acknowledge.complete(Unit)
        operation.join()
        assertTrue(repository.load().profiles.isEmpty())
        assertTrue(repository.load().profiles.all { it.secretRef in secrets.values })
    }

    @Test fun failedDeleteWriteRetainsReferencedKey() = runBlocking {
        val settings = MemorySettings()
        val secrets = MemorySecrets()
        val repository = SettingsRepository(settings, secrets) { false }
        val profile = repository.saveProfile(null, "Old", "8.8.8.8", "12000", "12000", InvitationSecret(testInvitation("8.8.8.8", 12000, 12000))).profiles.single()
        settings.failWrite = true
        assertThrows(IllegalStateException::class.java) { runBlocking { repository.deleteProfile(profile.id) } }
        assertEquals(profile.id, repository.load().profiles.single().id)
        assertTrue(profile.secretRef in secrets.values)
    }

    @Test fun blockingSecretWorkRunsOnDispatcherThread() = runBlocking {
        val caller = Thread.currentThread()
        val seen = mutableListOf<Thread>()
        val blocking = object : BlockingSecretStore {
            override fun put(ref: String, keys: InvitationSecret) { seen.add(Thread.currentThread()) }
            override fun get(ref: String): InvitationSecret { seen.add(Thread.currentThread()); return keys }
            override fun delete(ref: String) { seen.add(Thread.currentThread()) }
        }
        Executors.newSingleThreadExecutor().asCoroutineDispatcher().use { dispatcher ->
            val store = DispatchingSecretStore(blocking, dispatcher)
            store.put("ref", keys)
            store.get("ref")
            store.delete("ref")
        }
        assertEquals(3, seen.size)
        assertTrue(seen.all { it != caller })
        assertEquals(1, seen.toSet().size)
    }
}
