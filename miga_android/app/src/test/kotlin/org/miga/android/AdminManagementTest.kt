package org.miga.android

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.ZoneId

class AdminManagementTest {
    private val zone = ZoneId.of("Europe/Moscow")

    @Test fun serverVersionComesOnlyFromSuccessfulInstalledReply() {
        assertEquals("1.3.0.8",
            adminServerVersion(JSONObject().put("status", "installed").put("version", "1.3.0.8")))
        assertNull(adminServerVersion(JSONObject().put("status", "clean")))
        assertNull(adminServerVersion(JSONObject().put("status", "installed").put("version", "1.2 beta")))
        assertNull(adminServerVersion(JSONObject().put("status", "installed").put("version", "1".repeat(65))))
    }

    @Test fun versionIsNotClaimedBeforeCheckAndIsTimestampedAfterIt() {
        assertEquals("не проверена", adminVersionCaption(null, null))
        assertEquals("1.3.0.8 · на момент проверки по часам телефона 01.01.1970, 03:00",
            adminVersionCaption("1.3.0.8", 0L, zone))
    }

    @Test fun invitationAndRequestExpiryHaveDifferentLabels() {
        val invitation = adminInvitationExpiry(2_000L, 1_000L, zone)
        val request = adminRequestExpiry(2_000L, 1_000L, zone)
        assertEquals("Приглашение действует до 01.01.1970, 03:33", invitation)
        assertEquals("Код запроса действует до 01.01.1970, 03:33 (не более 10 минут)", request)
        assertNotEquals(invitation, request)
        assertTrue(adminInvitationExpiry(500L, 1_000L, zone).endsWith("(срок истёк)"))
        assertTrue(adminRequestExpiry(500L, 1_000L, zone).contains("срок истёк"))
    }

    @Test fun enrollmentCodeExpiryUsesLocalTimeOrExplicitlyUnknown() {
        assertEquals("Код действует до 01.01.1970, 03:00 (не более 10 минут)", adminEnrollmentCodeExpiry(0L, zone))
        assertEquals("Срок кода не указан", adminEnrollmentCodeExpiry(null, zone))
    }

    @Test fun loadedCaptionAppearsOnlyWhileServerReportsMorePages() {
        assertEquals("Загружено 2 доступов", adminLoadedAccessesCaption(2, true))
        assertNull(adminLoadedAccessesCaption(2, false))
        assertEquals("Загружено 0 доступов", adminLoadedAccessesCaption(0, true))
    }

    @Test fun nextCursorUsesJsonNullInsteadOfTextNull() {
        assertNull(adminNextCursor(JSONObject().put("next", JSONObject.NULL)))
        assertNull(adminNextCursor(JSONObject()))
        assertEquals("cursor", adminNextCursor(JSONObject().put("next", "cursor")))
    }

    @Test fun sessionsAreSummedOnlyOverLoadedRowsAndLimitStaysSeparate() {
        val rows = listOf(JSONObject().put("sessions", 3), JSONObject().put("sessions", 2))
        assertEquals("Сеансов по загруженным: 5", adminSessionsCaption(rows))
        assertEquals("Общий лимит сеансов: 24", adminSessionsLimitCaption(24))
        assertEquals("Общий лимит сеансов: неизвестен", adminSessionsLimitCaption(null))
    }

    @Test fun removalReceiptExpiresAfterDayAndExpiryDoesNotConfirmRemoval() {
        val now = 1_000_000L
        assertTrue(adminRemovalReceiptExpired(now - ADMIN_REMOVAL_RECEIPT_SECONDS, now))
        assertFalse(adminRemovalReceiptExpired(now - ADMIN_REMOVAL_RECEIPT_SECONDS + 1, now))
        assertFalse(adminRemovalReceiptExpired(0L, now))
    }

    @Test fun expiredAndMissingReceiptsHaveDifferentSafeMessages() {
        val expired = adminRemovalExpiredMessage()
        val missing = adminRemovalMissingMessage()
        assertNotEquals(expired, missing)
        assertTrue(expired, expired.contains("истёк"))
        assertTrue(missing, missing.contains("не найдена"))
        assertFalse(expired, expired.contains("Удаление подтверждено"))
        assertFalse(missing, missing.contains("Удаление подтверждено"))
    }
}
