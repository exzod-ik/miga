package org.miga.android

import org.junit.Assert.*
import org.junit.Test

class AppUpdateTest {
    private val body = """{"update":{"url":"https://example.org/app.apk","version":"1.4.10","changes":"VPN","size":1024,"sha256":"${"a".repeat(64)}"}}"""

    @Test fun numericVersions() {
        assertEquals("1.4.10",AppUpdate.parse(body,"1.4.9")?.version)
        assertNull(AppUpdate.parse(body,"1.4.10-qa"))
        assertNull(AppUpdate.parse(body,"1.5.0"))
        assertNull(AppUpdate.parse("""{"update":null}""","1.4.0"))
    }

    @Test fun malformedRelease() {
        for ((from,to) in listOf("https:" to "http:", "example.org" to "me@example.org",
            "1.4.10" to "1.4.10-beta","1024" to "0","1024" to "536870913","aaaa" to "zzzz")) {
            assertThrows(IllegalArgumentException::class.java) { AppUpdate.parse(body.replace(from,to),"1.4.9") }
        }
        assertThrows(IllegalArgumentException::class.java) { AppUpdate.parse("""{"lists":[]}""","1.0.0") }
    }
}
