package org.miga.android

import org.junit.Assert.assertEquals
import org.junit.Test

class VpsDirectoryTest {
    @Test fun newVpsStartsWithStandardPortValue() {
        assertEquals("22", vpsPortDraft(null))
    }

    @Test fun existingVpsOpensWithSavedPort() {
        assertEquals("2222", vpsPortDraft(2222))
        assertEquals("22", vpsPortDraft(22))
    }
}
