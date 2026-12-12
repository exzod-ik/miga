package org.miga.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class ProtocolCatalogTest {
    @Test fun selectsAlternativeWithoutOpeningSockets() {
        val test = ProtocolProvider("test:", { ServerQr("127.0.0.1", 1, 1, it, "key", "id") },
            { "id" }, { _, _, _, _ -> error("unexpected connection") })
        val catalog = ProtocolCatalog(test)
        assertEquals("test:value", catalog.provider("test:value").parse("test:value").invitation)
        assertThrows(IllegalArgumentException::class.java) { catalog.provider("unknown:value") }
        assertThrows(IllegalArgumentException::class.java) { ProtocolCatalog(test, test) }
        assertThrows(IllegalArgumentException::class.java) { protocols.provider("test:value") }
    }
}
