package org.miga.android

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class AdminEnrollmentTest {
    private val endpoint = AdminEndpoint("vps.example.org", 8443, "A".repeat(43), "f".repeat(64))
    private val requestId = "a".repeat(32)
    private val grantId = "b".repeat(32)
    private val request = PendingAdminRequest(endpoint, requestId)

    private fun response(state: String) = JSONObject().put("id", requestId).put("state", state)

    @Test fun keepsVerificationCodeAndRequiresMatchingRequestOnApproval() {
        val waiting = response("pending").put("code", "01234567").put("expires", 1_800_000_000L)
        assertEquals(AdminEnrollmentStatus.Waiting(request, "01234567", 1_800_000_000L),
            readEnrollmentStatus(endpoint, waiting))
        val approved = response("approved").put("grant_id", grantId)
        assertEquals(AdminEnrollmentStatus.Approved(request, grantId), readEnrollmentStatus(endpoint, approved, requestId))
        assertThrows(IllegalArgumentException::class.java) {
            readEnrollmentStatus(endpoint, approved, "c".repeat(32))
        }
    }

    @Test fun pendingStatusWithoutExpiryKeepsCodeAndReportsUnknownExpiry() {
        val waiting = response("pending").put("code", "01234567")
        assertEquals(AdminEnrollmentStatus.Waiting(request, "01234567", null),
            readEnrollmentStatus(endpoint, waiting))
        assertEquals("Срок кода не указан", adminEnrollmentCodeExpiry(null))
    }

    @Test fun stopsWaitingForEveryTerminalStateReturnedByServer() {
        for (state in listOf("expired", "rejected", "revoked", "cancelled", "superseded")) {
            assertEquals(AdminEnrollmentStatus.Closed(request, state),
                readEnrollmentStatus(endpoint, response(state), requestId))
        }
    }
}
