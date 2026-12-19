package org.miga.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class VpsOutcomeTest {
    @Test fun visibilityDependsOnConnectionAndRouteOnly() {
        val managed = VpsOutcome.Connected(VpsAccess.Probe.MANAGED)
        assertEquals(managed, managed.visible(true, true, true))
        assertNull(managed.visible(true, true, false))
        assertNull(managed.visible(true, false, true))
        val denied = VpsOutcome.Connected(VpsAccess.Probe.DENIED)
        assertEquals(denied, denied.visible(true, true, false))
        assertEquals(VpsOutcome.Closed, managed.disconnected())
        assertEquals(VpsOutcome.Closed, VpsOutcome.Checking.disconnected())
        assertNull(VpsOutcome.Closed.visible(true, false, false))
        assertEquals(VpsOutcome.Closed, VpsOutcome.Closed.visible(false, false, false))
        for (text in listOf("SSH подключён · Управление доступно", "SSH disconnected")) {
            val message = VpsOutcome.Message(text)
            assertEquals(message, message.disconnected().visible(false, false, false))
        }
    }
}
