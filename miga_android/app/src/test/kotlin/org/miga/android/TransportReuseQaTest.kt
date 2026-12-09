package org.miga.android

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TransportReuseQaTest {
    private val original = ServerSession("192.88.99.10", 0xc058630a.toInt(), 7000, 7009, "test-access", "test-identity")
    private val full = SessionSettings(mapOf("main" to original), emptyMap(), captureMode = CaptureMode.FULL_PUBLIC_IPV4)

    private fun split(profiles: Map<String, ServerSession>, mode: CaptureMode = CaptureMode.ASSIGNED_APPS) =
        SessionSettings(profiles, mapOf("org.example.app" to "main"), captureMode = mode)

    @Test fun expectsSameVerifiedTransportInBothDirections() {
        val configured = split(mapOf("main" to original))
        assertTrue(sameSimpleModeTransport(full, configured))
        assertTrue(sameSimpleModeTransport(configured, full))
        assertFalse(sameSimpleModeTransport(configured, configured))
    }

    @Test fun rejectsAmbiguousOrChangedTransportAndMixedIpDomainCapture() {
        val another = ServerSession("192.88.99.10", original.serverIp, 7000, 7009, "another-access", "another-identity")
        val moved = ServerSession("192.88.99.10", original.serverIp, 7001, 7009, original.invitation, original.loginKey)
        assertFalse(sameSimpleModeTransport(full, split(mapOf("main" to another))))
        assertFalse(sameSimpleModeTransport(full, split(mapOf("main" to moved))))
        assertFalse(sameSimpleModeTransport(full, split(mapOf("renamed-id" to original))))
        assertFalse(sameSimpleModeTransport(full, split(mapOf("main" to original, "other" to another))))
        assertFalse(sameSimpleModeTransport(full, split(mapOf("main" to original), CaptureMode.PUBLIC_IPV4_RULES)))
        assertFalse(sameSimpleModeTransport(full, split(emptyMap())))
    }
}
