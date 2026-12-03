package org.miga.android

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class AdminCheckCacheTest {
    private class MemoryChecks : AdminCheckStorage {
        val values = mutableMapOf<String, String>()
        override fun read(key: String): String? = values[key]
        override fun write(key: String, value: String) { values[key] = value }
        override fun clear(keys: List<String>) { keys.forEach { values.remove(it) } }
    }

    @Test fun restoresOnlyLastSuccessfulCheckForItsOwnProfileAndKind() {
        val storage = MemoryChecks()
        val cache = AdminCheckCache(storage, "installation-a/grant-a")
        val initial = cache.rememberSuccess(AdminCheckKind.SERVICE, "работала", 1_900_000_000_000L)
        assertNull(cache.rememberSuccess(AdminCheckKind.SERVICE, null, 1_900_000_000_100L))
        val restored = AdminCheckCache(storage, "installation-a/grant-a")
        assertEquals(mapOf(AdminCheckKind.SERVICE to initial), restored.read())
        assertTrue(checkNotNull(initial).caption(AdminCheckKind.SERVICE).contains("по состоянию на"))
        assertTrue(AdminCheckCache(storage, "installation-a/grant-b").read().isEmpty())
        assertTrue(AdminCheckCache(storage, "installation-b/grant-a").read().isEmpty())

        val fresh = restored.rememberSuccess(AdminCheckKind.SERVICE, "была остановлена", 1_900_000_000_200L)
        assertEquals(fresh, cache.read()[AdminCheckKind.SERVICE])
    }

    @Test fun revokeClearsOnlyTheAffectedHistoryAndRemovalClearsTheProfile() {
        val storage = MemoryChecks()
        val cache = AdminCheckCache(storage, "installation/grant-a")
        val other = AdminCheckCache(storage, "installation/grant-b")
        cache.rememberSuccess(AdminCheckKind.SERVICE, "работала", 1L)
        cache.rememberSuccess(AdminCheckKind.ACCESS, "доступов: 2", 1L)
        other.rememberSuccess(AdminCheckKind.PORTS, "UDP 10000–15000", 1L)
        cache.clear(setOf(AdminCheckKind.ACCESS))
        assertEquals(setOf(AdminCheckKind.SERVICE), cache.read().keys)
        cache.clear(AdminCheckKind.entries.toSet())
        assertTrue(cache.read().isEmpty())
        assertEquals(setOf(AdminCheckKind.PORTS), other.read().keys)
    }

    @Test fun onlyCompleteRepliesCanProduceHistoricalSummaries() {
        fun answer(reply: JSONObject, state: String = "succeeded") = JSONObject().put("state", state).put("reply", reply)
        val installed = JSONObject().put("status", "installed")
        assertNull(adminServiceCheck(answer(installed)))
        assertNull(adminServiceCheck(answer(installed.put("active", true), "unknown")))
        assertEquals("работала", adminServiceCheck(answer(installed)))
        val ports = JSONObject().put("status", "loaded").put("start", 10000).put("end", 15000).put("active", false)
        assertNull(adminPortCheck(answer(ports), portSnapshot(ports)))
        ports.put("digest", "a".repeat(64))
        assertNull(adminPortCheck(answer(ports, "unknown"), portSnapshot(ports)))
        assertEquals("UDP 10000–15000", adminPortCheck(answer(ports), portSnapshot(ports)))

        val client = JSONObject().put("id", "b".repeat(22)).put("name", "Private client").put("limit", 1).put("sessions", 0)
        val list = JSONObject().put("clients", JSONArray().put(client))
        assertNull(adminClientPage(answer(list)))
        list.put("next", JSONObject.NULL)
        assertNull(adminClientPage(answer(list, "unknown")))
        val page = checkNotNull(adminClientPage(answer(list)))
        val summary = adminClientCheck(page.clients.size, page.next != null)
        assertEquals("доступов: 1", summary)
        assertFalse(summary.contains("Private client"))
        client.remove("sessions")
        assertNull(adminClientPage(answer(list)))
    }
}
