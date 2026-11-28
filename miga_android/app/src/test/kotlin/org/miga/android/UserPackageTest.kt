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
        val replace = dest.repo.previewPackage(pack,true,false)
        assertEquals(before, dest.repo.load())
        assertTrue(replace.changes.any { it.contains("Удалить домен old.example") })
        val after = dest.repo.applyPackage(replace)
        assertEquals(listOf("target.example"),after.domainRules.map { it.pattern })
        assertEquals(other, after.ipv4Rules.single().profileId)
        assertEquals(before.profiles.last(), after.profiles.last())
        assertEquals(before.profiles.first().secretRef,after.profiles.first().secretRef)
    }

    @Test fun malformedFilesAndForeignPlatform() = runBlocking {
        val source = Fixture()
        val id = source.add("A", "8.8.8.8")
        source.repo.assignPackage("org.example.app", id)
        val bytes = source.repo.exportPackage(setOf(id), setOf(id))
        val raw = bytes.decodeToString()
        for (bad in listOf(raw.dropLast(1), raw+"{}", raw.replace("\"version\":1","\"version\":2"),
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
