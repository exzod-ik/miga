package org.miga.android

import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class UserPackageTest {
    private class Store : SettingsStore {
        var value = StoredSettings(null)
        var fail = false
        var ambiguous = false
        override suspend fun read() = value
        override suspend fun write(document: String, full: FullPreferences) {
            if (fail) error("before write")
            value = StoredSettings(document, full)
            if (ambiguous) error("after commit")
        }
    }
    private class Secrets : SecretStore {
        val rows = mutableMapOf<String, InvitationSecret>()
        var reads = 0
        override suspend fun get(ref: String): InvitationSecret { reads++; return rows[ref] ?: throw SecretUnavailable() }
        override suspend fun put(ref: String, keys: InvitationSecret) { rows[ref] = keys }
        override suspend fun delete(ref: String) { rows.remove(ref) }
    }
    private class Fixture {
        val store = Store()
        val secrets = Secrets()
        val repo = SettingsRepository(store, secrets) { false }
        suspend fun add(name: String, ip: String) = repo.saveProfile(null, name, ip, "12000", "12000",
            InvitationSecret(testInvitation(ip, 12000, 12000))).profiles.last().id
    }
    private fun decode(bytes: ByteArray) = UserPackageCodec.read(bytes.inputStream())
    @Test fun firstInvitationCanStartWithoutRulesAndRespectsSavedRouting() = runBlocking {
        val clean = Fixture()
        val invitation = testInvitation()
        val legacy = decode(invitation.toByteArray())
        val applied = clean.repo.applyPackage(clean.repo.previewPackage(legacy, false, false))
        val primary = applied.profiles.single().id
        assertEquals(primary, applied.full.profileId)
        assertEquals(CaptureMode.FULL_PUBLIC_IPV4, clean.repo.snapshot(emptySet(), true).captureMode)
        clean.repo.configureRouting(primary, false)
        assertFalse(clean.repo.applyPackage(clean.repo.previewPackage(legacy, false, false)).full.enabled)
        val source = Fixture()
        val a = source.add("A", "8.8.8.8")
        val explicit = decode(source.repo.exportPackage(setOf(a), setOf(a)))
        val target = Fixture()
        assertFalse(target.repo.previewPackage(explicit, false, true).after.full.enabled)
        source.repo.saveDomainRule(null, a, "example.org")
        val withRules = decode(source.repo.exportPackage(setOf(a), setOf(a)))
        val implicit = UserPackage(withRules.servers, withRules.platform, null)
        assertFalse(target.repo.previewPackage(implicit, false, false).after.full.enabled)
        val manual = Fixture()
        assertTrue(manual.repo.saveProfile(null, "A", "8.8.8.8", "12000", "12000",
            InvitationSecret(invitation), firstInvitation = true).full.enabled)
    }

    @Test fun invitationProtocolSurvivesImport() = runBlocking {
        val encoder = java.util.Base64.getUrlEncoder().withoutPadding()
        val decoder = java.util.Base64.getUrlDecoder()
        val legacy = testInvitation()
        val fields = org.json.JSONObject(decoder.decode(legacy.substring(6)).decodeToString())
        for (version in listOf("2.0", "2.1")) {
            fields.put("protocol", version)
            val invitation = "miga2:" + encoder.encodeToString(fields.toString().encodeToByteArray())
            val fixture = Fixture()
            fixture.repo.applyPackage(fixture.repo.previewPackage(decode(invitation.encodeToByteArray()), false, false))
            val profile = fixture.repo.snapshot(emptySet(), true).profiles.values.single()
            assertEquals(version, profile.protocol)
        }
        assertNull(parseServerQr(legacy).protocol)
        fields.put("protocol", "2.2")
        val unsupported = "miga2:" + encoder.encodeToString(fields.toString().encodeToByteArray())
        assertTrue(runCatching { parseServerQr(unsupported) }.isFailure)
    }

    @Test fun portableFixtureMatchesWindowsContract() {
        val pack = requireNotNull(javaClass.getResourceAsStream("/user-package-v1.json")).use(UserPackageCodec::read)
        val row = pack.servers.single()
        assertEquals(row.id, pack.routing?.primary)
        assertTrue(pack.routing!!.split)
        assertNull(row.invitation)
        assertEquals(listOf("org.example.browser"), row.apps)
        assertEquals(listOf("9.9.9.0/24"), row.ipv4)
        assertEquals(listOf("*.example.org"), row.domains)
    }

    @Test fun selectedServersCarryInvitationsButRouteReferencesDoNot() = runBlocking {
        val src = Fixture()
        val a = src.add("A", "8.8.8.8")
        val b = src.add("B", "9.9.9.9")
        src.repo.saveDomainRule(null, b, "second.example")
        val saved = src.repo.load()
        val pack = saved.exportablePackage(ThemeChoice.SYSTEM)
        suspend fun export(ids: Set<String>) = decode(src.repo.exportSelection(saved,
            pack.select(pack.allSelected().copy(servers = ids))))
        val initial = src.secrets.reads
        assertTrue(export(emptySet()).servers.all { it.routesOnly && it.invitation == null })
        assertEquals(initial, src.secrets.reads)
        val mixed = export(setOf(a)).servers.associateBy { it.id }
        assertEquals(testInvitation("8.8.8.8"), mixed.getValue(a).invitation)
        assertNull(mixed.getValue(b).invitation)
        assertEquals(initial + 1, src.secrets.reads)
        val both = export(setOf(a, b))
        val target = Fixture()
        val imported = target.repo.applyPackage(target.repo.previewPackage(both, false, true))
        assertEquals(2, imported.profiles.size)
        imported.profiles.forEach { assertEquals(testInvitation(it.address), target.repo.exportInvitation(it.id)) }
        src.secrets.rows.clear()
        assertTrue(runCatching { export(setOf(a, b)) }.isFailure)
    }

    @Test fun roundTripSubsetAndIdempotence() = runBlocking {
        val src = Fixture()
        val a = src.add("A", "8.8.8.8")
        val b = src.add("B", "9.9.9.9")
        src.repo.assignPackage("org.example.one", a)
        src.repo.saveIpv4Rule(null, a, "4.4.4.4")
        src.repo.saveDomainRule(null, a, "*.example.org")
        src.repo.saveDomainRule(null, b, "second.example")
        src.repo.setFullMode(true)
        val settingsOnly = src.repo.exportPackage(setOf(a), emptySet())
        assertEquals(0, src.secrets.reads)
        assertFalse(settingsOnly.decodeToString().contains("miga2:"))
        assertEquals(listOf(a), decode(settingsOnly).servers.map { it.id })
        val target = Fixture()
        val first = target.repo.previewPackage(decode(settingsOnly), false, true)
        assertTrue(first.after.profiles.single().requiresInvitation)
        assertNull(target.store.value.document)
        target.repo.applyPackage(first)
        assertTrue(target.repo.load().full.enabled)
        assertThrows(IllegalArgumentException::class.java) { runBlocking { target.repo.snapshot(emptySet(), false) } }
        val bytes = src.repo.exportPackage(setOf(a,b), setOf(a))
        val pack = decode(bytes)
        val real = target.repo.applyPackage(target.repo.previewPackage(pack, false, false))
        assertFalse(real.profiles.first { it.id == a }.requiresInvitation)
        assertTrue(real.profiles.first { it.id == b }.requiresInvitation)
        assertEquals("*.example.org", real.domainRules.first().pattern)
        assertEquals(a, real.assignments["org.example.one"])
        assertEquals(testInvitation("8.8.8.8", 12000, 12000),
            target.repo.snapshot(emptySet(), false).profiles.getValue(a).invitation)
        assertEquals(1, target.secrets.rows.size)
        assertEquals(real, target.repo.applyPackage(target.repo.previewPackage(pack, false, false)))
        assertArrayEquals(bytes, target.repo.exportPackage(setOf(a,b), setOf(a)))
    }

    @Test fun scopedReplacementAndCrossScopeConflict() = runBlocking {
        val source = Fixture()
        val a = source.add("A", "8.8.8.8")
        source.repo.saveDomainRule(null,a,"target.example")
        source.repo.assignPackage("org.example.app", a)
        val pack = decode(source.repo.exportPackage(setOf(a), emptySet()))
        val dest = Fixture()
        val localA = dest.add("Local A", "8.8.8.8")
        val other = dest.add("Other", "9.9.9.9")
        dest.repo.assignPackage("org.example.app", other)
        dest.repo.saveDomainRule(null,localA,"old.example")
        dest.repo.saveIpv4Rule(null,other,"9.0.0.1")
        val merged = dest.repo.previewPackage(pack, false, false)
        assertTrue(merged.changes.any { it.contains("Конфликт") })
        assertEquals(other, merged.after.assignments["org.example.app"])
        assertEquals(2, merged.after.profiles.size)
        assertThrows(IllegalArgumentException::class.java) { runBlocking { dest.repo.previewPackage(pack,true,false) } }
        dest.repo.assignPackage("org.example.app",null)
        val before = dest.repo.load()
        val migrated = before.unified()
        val updated = planImport(migrated, pack, true, false, false) { error("No credentials expected") }.after.unified()
        assertEquals(listOf("target.example"), RoutePlan(updated).domains.map { it.pattern })
        assertEquals(updated, planImport(updated, pack, false, false, false) { error("No credentials expected") }.after)
        assertEquals(updated, planImport(updated, pack, true, false, false) { error("No credentials expected") }.after)
        val replace = dest.repo.previewPackage(pack,true,false)
        assertEquals(before, dest.repo.load())
        assertTrue(replace.changes.any { it.contains("Удалить домен old.example") })
        val after = dest.repo.applyPackage(replace)
        assertEquals(listOf("target.example"),after.domainRules.map { it.pattern })
        assertEquals(other, after.ipv4Rules.single().profileId)
        assertEquals(before.profiles.last(), after.profiles.last())
        assertEquals(before.profiles.first().secretRef,after.profiles.first().secretRef)
    }

    @Test fun exactIpAndDomainConflictsAreVisibleAndNeverCreateTwoOwners() = runBlocking {
        val fixture = Fixture()
        val a = fixture.add("A", "8.8.8.8")
        val b = fixture.add("B", "9.9.9.9")
        fixture.repo.saveIpv4Rule(null, a, "8.8.4.7/24")
        fixture.repo.saveDomainRule(null, a, "BÜCHER.example.")
        val source = SharedServer(newId(), "B", "9.9.9.9", 12000, 12000, emptyList(),
            listOf("8.8.4.0-8.8.4.255"), listOf("xn--bcher-kva.example"), null)
        val packet = decode(UserPackageCodec.encode(UserPackage(listOf(source), "android", null)))
        val before = fixture.repo.load()
        val targets = mapOf(source.id to ImportTarget.Local(b))
        val supplement = fixture.repo.previewPackage(packet, false, false, targets)
        assertEquals(2, supplement.changes.count { it.startsWith("Конфликт ") })
        assertEquals(before.ipv4Rules, supplement.after.ipv4Rules)
        assertEquals(before.domainRules, supplement.after.domainRules)
        assertThrows(IllegalArgumentException::class.java) { runBlocking {
            fixture.repo.previewPackage(packet, true, false, targets)
        } }
        assertEquals(before, fixture.repo.load())
        val sourceA = SharedServer(newId(), "A", "8.8.8.8", 12000, 12000, emptyList(),
            listOf("8.8.4.0/24"), listOf("xn--bcher-kva.example"), null)
        val both = decode(UserPackageCodec.encode(UserPackage(listOf(source, sourceA), "android", null)))
        for (replace in listOf(false, true)) assertThrows(IllegalArgumentException::class.java) { runBlocking {
            fixture.repo.previewPackage(both, replace, false,
                mapOf(source.id to ImportTarget.Local(b), sourceA.id to ImportTarget.Local(a)))
        } }
        assertEquals(before, fixture.repo.load())
    }

    @Test fun twoSourcesCanShareOneTargetInBothModes() = runBlocking {
        for (replace in listOf(false, true)) {
            val fixture = Fixture()
            val target = fixture.add("Destination", "8.8.8.8")
            val outside = fixture.add("Outside", "4.4.4.4")
            fixture.repo.saveDomainRule(null, target, "old.example")
            fixture.repo.saveDomainRule(null, outside, "outside.example")
            val access = fixture.repo.exportInvitation(target)
            val a = SharedServer(newId(), "A", "1.1.1.1", 12000, 12000,
                listOf("org.example.same"), listOf("8.8.4.4"), listOf("first.example"),
                testInvitation("1.1.1.1"))
            val b = SharedServer(newId(), "B", "9.9.9.9", 12000, 12000,
                listOf("org.example.same"), listOf("8.8.4.4"), listOf("second.example"), null)
            val pack = decode(UserPackageCodec.encode(UserPackage(listOf(a, b), "android", SharedRouting(b.id, false))))
            val mapping = mapOf(a.id to ImportTarget.Local(target), b.id to ImportTarget.Local(target))
            val before = fixture.repo.load()
            val preview = fixture.repo.previewPackage(pack, replace, true, mapping)
            assertEquals(before, fixture.repo.load())
            assertTrue(preview.changes.any { it.contains("сохраняется локальное приглашение") })
            val result = fixture.repo.applyPackage(preview)
            assertEquals(before.profiles, result.profiles)
            assertEquals(access, fixture.repo.exportInvitation(target))
            assertEquals(target, result.activeProfileId)
            assertEquals(target, result.full.profileId)
            assertEquals(mapOf("org.example.same" to target), result.assignments)
            assertEquals(listOf("8.8.4.4"), result.ipv4Rules.map { it.expression })
            assertEquals(setOf("first.example", "second.example") + if (replace) emptySet() else setOf("old.example"),
                result.domainRules.filter { it.profileId == target }.map { it.pattern }.toSet())
            assertEquals("outside.example", result.domainRules.single { it.profileId == outside }.pattern)
            assertEquals(result, fixture.repo.applyPackage(fixture.repo.previewPackage(pack, replace, true, mapping)))
            assertThrows(IllegalArgumentException::class.java) { runBlocking {
                fixture.repo.previewPackage(pack, replace, false,
                    mapOf(a.id to ImportTarget.Local(target), b.id to ImportTarget.Local(outside)))
            } }
        }
    }

    @Test fun automaticTargetsUseUniqueEndpointAndRequestManualChoiceForAmbiguity() = runBlocking {
        val fixture = Fixture()
        val first = fixture.add("First", "8.8.8.8")
        val endpoint = SharedServer(newId(), "Exact", "8.8.8.8", 12000, 12000, emptyList(), emptyList(), emptyList(), null)
        val onlyIp = SharedServer(newId(), "IP", "8.8.8.8", 12002, 12002, emptyList(), emptyList(), emptyList(), null)
        val pack = UserPackage(listOf(endpoint, onlyIp), "android", null)
        val sameId = SharedServer(first, "From another address", "1.1.1.1", 12000, 12000,
            emptyList(), emptyList(), emptyList(), null)
        assertEquals(ImportTarget.Local(first),
            fixture.repo.suggestPackageTargets(UserPackage(listOf(sameId), "android", null))[first])
        val original = testInvitation("8.8.8.8").substringAfter("miga2:")
        val base64 = java.util.Base64.getUrlEncoder().withoutPadding()
        val json = org.json.JSONObject(java.util.Base64.getUrlDecoder().decode(original).decodeToString())
        json.put("client_id", base64.encodeToString(ByteArray(16) { 42 }))
        val contradictory = SharedServer(endpoint.id, "Different access", "8.8.8.8", 12000, 12000,
            emptyList(), emptyList(), emptyList(), "miga2:" + base64.encodeToString(json.toString().encodeToByteArray()))
        assertNull(fixture.repo.suggestPackageTargets(UserPackage(listOf(contradictory), "android", null))[endpoint.id])
        assertEquals(mapOf(endpoint.id to ImportTarget.Local(first), onlyIp.id to ImportTarget.Local(first)),
            fixture.repo.suggestPackageTargets(pack))
        fixture.repo.saveProfile(null, "Second", "8.8.8.8", "12001", "12001",
            InvitationSecret(testInvitation("8.8.8.8", 12001, 12001)))
        assertEquals(ImportTarget.Local(first), fixture.repo.suggestPackageTargets(pack)[endpoint.id])
        assertNull(fixture.repo.suggestPackageTargets(pack)[onlyIp.id])
        assertThrows(IllegalArgumentException::class.java) { runBlocking { fixture.repo.previewPackage(pack, false, false) } }
        Unit
    }

    @Test fun malformedFilesAndForeignPlatform() = runBlocking {
        val source = Fixture()
        val id = source.add("A", "8.8.8.8")
        source.repo.assignPackage("org.example.app", id)
        val bytes = source.repo.exportPackage(setOf(id), setOf(id))
        val raw = bytes.decodeToString()
        for (bad in listOf(raw.dropLast(1), raw+"{}", raw.replace("\"version\":1","\"version\":3"),
            raw.replace("\"version\":1","\"version\":1,\"version\":1"), raw.replace("\"host\":","\"ssh_key\":\"x\",\"host\":"),
            raw.replace("\"8.8.8.8\"","\"1.1.1.1\""), " ".repeat(UserPackageCodec.MAX_BYTES+1))) {
            assertThrows(IllegalArgumentException::class.java) { decode(bad.toByteArray()) }
        }
        val foreign = decode(raw.replace("\"platform\":\"android\"","\"platform\":\"windows\"")
            .replace("org.example.app","browser.exe").toByteArray())
        val preview = source.repo.previewPackage(foreign,true,false)
        assertEquals(id,preview.after.assignments["org.example.app"])
        assertTrue(preview.changes.any { it.contains("Windows") })
    }

    @Test fun versionTwoSelectionImportsOnlyChosenRulesWithoutCreatingServers() = runBlocking {
        val fixture = Fixture()
        val id = fixture.add("A", "8.8.8.8")
        fixture.repo.saveDomainRule(null, id, "second.example")
        val windows = UserPackageCodec.parse("""{
            "format":"miga-user","version":2,"platform":"windows","settings":{"mss":1360,"log":"none","dns":true,"theme":"Dark"},
            "servers":[{"id":"$id","name":"A","host":"8.8.8.8","ports":[12000,12000],"apps":["browser.exe"],
                "ipv4":[],"domains":["first.example","unselected.example"],"routes_only":true}]
        }""")
        val onlyRule = windows.select(PackageSelection(rules = setOf(ExchangeRule(id, RouteTab.DOMAINS, "first.example"))))
        assertNull(onlyRule.settings)
        assertTrue(onlyRule.servers.single().routesOnly)
        assertEquals(ThemeChoice.DARK, windows.settings?.theme)
        val preview = fixture.repo.previewPackage(onlyRule, false, false)
        assertEquals(setOf("first.example", "second.example"), preview.after.domainRules.map { it.pattern }.toSet())
        assertTrue(preview.after.assignments.isEmpty())
        val missing = Fixture().repo.previewPackage(onlyRule, false, false)
        assertTrue(missing.after.profiles.isEmpty())
        assertTrue(missing.changes.single().contains("сервер не найден"))
        val outgoing = fixture.repo.load().exportablePackage(ThemeChoice.LIGHT)
        val options = outgoing.select(PackageSelection(settings = true))
        assertEquals(options, decode(UserPackageCodec.encode(options)))
    }

    @Test fun stagedProfileThemeAndRuleStayInMemoryUntilCommitted() = runBlocking {
        val fixture = Fixture()
        val editor = SettingsEditor(fixture.secrets).apply { load(fixture.store.value) }
        val staging = SettingsRepository(editor, editor) { false }
        val access = UserPackageCodec.parse(testInvitation())
        val stage = staging.previewPackage(access, false, false)
        val id = staging.applyPackage(stage).profiles.single().id
        staging.saveDomainRule(null, id, "example.org")
        staging.setServerEnabled(id, false)
        editor.selectTheme(ThemeChoice.DARK)
        assertTrue(editor.hasChanges)
        assertEquals(ThemeChoice.DARK, editor.theme)
        assertNull(fixture.store.value.document)
        assertTrue(fixture.secrets.rows.isEmpty())
        val changed = editor.changes()
        val committed = fixture.repo.applyPackage(changed)
        assertFalse(SettingsCodec.decode(fixture.store.value.document).profiles.single().enabled)
        assertEquals("example.org", committed.domainRules.single().pattern)
        assertEquals(1, fixture.secrets.rows.size)
        editor.load(fixture.store.value)
        staging.setServerEnabled(id, true)
        editor.discard()
        assertFalse(editor.hasChanges)
        assertFalse(editor.read().decode().profiles.single().enabled)
    }

    @Test fun themeSavesIndependentlyOfPendingVpnConfiguration() = runBlocking {
        val fixture = Fixture()
        val server = fixture.add("A", "8.8.8.8")
        val initial = fixture.store.value
        val editor = SettingsEditor(fixture.secrets).apply { load(initial) }
        val staging = SettingsRepository(editor, editor) { false }
        suspend fun persistTheme(theme: ThemeChoice) { fixture.store.value = fixture.store.value.copy(theme = theme) }

        editor.saveTheme(ThemeChoice.DARK, ::persistTheme)
        assertEquals(initial.copy(theme = ThemeChoice.DARK), fixture.store.value)
        assertFalse(editor.hasChanges)

        staging.saveDomainRule(null, server, "example.org")
        editor.selectTheme(ThemeChoice.SYSTEM)
        editor.saveTheme(ThemeChoice.LIGHT, ::persistTheme)
        assertEquals(initial.copy(theme = ThemeChoice.LIGHT), fixture.store.value)
        assertEquals("example.org", editor.changes().after.domainRules.single().pattern)
        assertEquals(ThemeChoice.LIGHT, editor.theme)
        assertTrue(editor.hasChanges)

        editor.discard()
        assertEquals(ThemeChoice.LIGHT, editor.theme)
        assertFalse(editor.hasChanges)
    }

    @Test fun legacyAccessOnlyStalePreviewAndAtomicCommit() = runBlocking {
        val dest = Fixture()
        val legacy = decode(testInvitation("8.8.8.8",12000,12000).toByteArray())
        val preview = dest.repo.previewPackage(legacy,false,false)
        dest.store.fail = true
        assertThrows(IllegalStateException::class.java) { runBlocking { dest.repo.applyPackage(preview) } }
        assertTrue(dest.secrets.rows.isEmpty())
        assertNull(dest.store.value.document)
        dest.store.fail = false
        dest.store.ambiguous = true
        val profile = dest.repo.applyPackage(preview).profiles.single()
        assertEquals(1,dest.secrets.rows.size)
        dest.store.ambiguous = false
        dest.repo.saveDomainRule(null,profile.id,"keep.example")
        assertThrows(IllegalStateException::class.java) { runBlocking { dest.repo.applyPackage(preview) } }
        val repeat = dest.repo.previewPackage(legacy,true,false)
        assertEquals("keep.example", repeat.after.domainRules.single().pattern)
        assertTrue(repeat.secrets.isEmpty())
    }
}
