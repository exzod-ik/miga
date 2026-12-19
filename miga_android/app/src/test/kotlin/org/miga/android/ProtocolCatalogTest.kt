package org.miga.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class ProtocolCatalogTest {
    @Test fun mobilePathSettingsRespectLimits() {
        assertEquals(UdpWarmupConfig(0, 1, 255, 0, 0), UdpWarmupConfig(-1, 0, -1, -1, 2).normalized())
        assertEquals(UdpWarmupConfig(6, 1400, 0, 1000, 1), UdpWarmupConfig(7, 1401, 256, 1001, 1).normalized())
        val single = UdpWarmupConfig(1, 1000, 0, 150, 0)
        assertEquals(single, single.normalized())
        val supports = protocols.provider("miga2:value").supportsAdministration
        for (mode in listOf("auto", "2.1", "3.0", "v2")) assertEquals(true, supports(mode))
        for (mode in listOf("2.0", "unknown")) assertEquals(false, supports(mode))
    }

    @Test fun selectsAlternativeWithoutOpeningSockets() {
        val test = ProtocolProvider("test:", { ServerQr("127.0.0.1", 1, 1, it, "key", "id") },
            { "id" }, { _, _, _, _ -> error("unexpected connection") })
        val catalog = ProtocolCatalog(test.copy(supportsAdministration = { it == "test-wire" }))
        assertEquals(true, catalog.provider("test:value").supportsAdministration("test-wire"))
        assertEquals(false, catalog.provider("test:value").supportsAdministration("2.1"))
        assertEquals(false, protocols.provider("miga2:value").supportsAdministration("2.0"))
        assertEquals(true, protocols.provider("miga2:value").supportsAdministration("auto"))
        assertEquals("test:value", catalog.provider("test:value").parse("test:value").invitation)
        assertThrows(IllegalArgumentException::class.java) { catalog.provider("unknown:value") }
        assertThrows(IllegalArgumentException::class.java) { ProtocolCatalog(test, test) }
        assertThrows(IllegalArgumentException::class.java) { protocols.provider("test:value") }
    }
}
