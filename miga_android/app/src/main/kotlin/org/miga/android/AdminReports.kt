package org.miga.android

import org.json.JSONObject
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

internal fun adminNowSeconds(): Long = System.currentTimeMillis() / 1000

internal fun adminLocalDateTime(epochSeconds: Long, zone: ZoneId = ZoneId.systemDefault(),
                                locale: Locale = Locale.ROOT): String =
    Instant.ofEpochSecond(epochSeconds).atZone(zone)
        .format(DateTimeFormatter.ofPattern("dd.MM.yyyy, HH:mm", locale))

internal fun adminInvitationExpiry(expires: Long, now: Long = adminNowSeconds(),
                                   zone: ZoneId = ZoneId.systemDefault(),
                                   locale: Locale = Locale.ROOT): String =
    "Приглашение действует до " + adminLocalDateTime(expires, zone, locale) +
        (if (expires <= now) " (срок истёк)" else "")

internal fun adminRequestExpiry(expires: Long, now: Long = adminNowSeconds(),
                                zone: ZoneId = ZoneId.systemDefault(),
                                locale: Locale = Locale.ROOT): String =
    "Код запроса действует до " + adminLocalDateTime(expires, zone, locale) + " (не более 10 минут)" +
        (if (expires <= now) " · срок истёк" else "")

internal fun adminServerVersion(reply: JSONObject?): String? {
    if (reply == null || reply.optString("status") != "installed") return null
    val version = reply.optString("version")
    return version.takeIf { it.isNotEmpty() && it.length <= 64 && it.all { char -> char.isDigit() || char == '.' } }
}

internal fun adminVersionCaption(version: String?, checkedAt: Long?, zone: ZoneId = ZoneId.systemDefault(),
                                 locale: Locale = Locale.ROOT): String =
    when {
        version == null -> "не проверена"
        checkedAt == null -> version
        else -> version + " · на момент проверки по часам телефона " + adminLocalDateTime(checkedAt, zone, locale)
    }

internal fun adminNextCursor(reply: JSONObject?): String? =
    reply?.takeIf { !it.isNull("next") }?.optString("next")?.takeIf { it.isNotEmpty() }

internal fun adminLoadedAccessesCaption(count: Int, hasMore: Boolean): String? =
    if (hasMore) "Загружено $count доступов" else null

internal fun adminSessionsCaption(clients: List<JSONObject>): String =
    "Сеансов по загруженным: " + clients.sumOf { it.optInt("sessions") }

internal fun adminSessionsLimitCaption(maxSessions: Int?): String =
    "Общий лимит сеансов: " + (maxSessions?.toString() ?: "неизвестен")

internal const val ADMIN_REMOVAL_RECEIPT_SECONDS = 24L * 60 * 60

internal fun adminRemovalReceiptExpired(startedAt: Long, now: Long): Boolean =
    startedAt > 0 && now >= startedAt + ADMIN_REMOVAL_RECEIPT_SECONDS

internal fun adminRemovalExpiredMessage(): String =
    "Срок квитанции удаления (24 ч) истёк. Удаление не подтверждено."

internal fun adminRemovalMissingMessage(): String =
    "Квитанция удаления не найдена или её срок истёк. Удаление не подтверждено."
