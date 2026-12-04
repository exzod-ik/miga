package org.miga.android

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.text.DateFormat
import java.util.Date
import java.util.Locale

internal enum class AdminCheckKind(val caption: String) {
    SERVICE("Служба"), PORTS("Порты MIGA"), ACCESS("VPN-доступы"),
}

internal data class AdminCheckRecord(val summary: String, val checkedAt: Long) {
    init { require(summary.isNotBlank() && summary.length <= 160 && checkedAt > 0) }

    fun caption(kind: AdminCheckKind): String {
        val time = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.MEDIUM, Locale.forLanguageTag("ru-RU"))
            .format(Date(checkedAt))
        return "${kind.caption} по состоянию на $time: $summary"
    }
}

internal interface AdminCheckStorage {
    fun read(key: String): String?
    fun write(key: String, value: String)
    fun clear(keys: List<String>)
}

private class PreferenceCheckStorage(context: Context) : AdminCheckStorage {
    private val prefs = context.applicationContext.getSharedPreferences("miga_admin_last_checks", 0)

    override fun read(key: String): String? = prefs.getString(key, null)

    override fun write(key: String, value: String) {
        check(prefs.edit().putString(key, value).commit())
    }

    override fun clear(keys: List<String>) {
        val edit = prefs.edit()
        keys.forEach { edit.remove(it) }
        check(edit.commit())
    }
}

internal class AdminCheckCache(private val storage: AdminCheckStorage, private val scope: String) {
    constructor(context: Context, profile: AdminProfile) : this(PreferenceCheckStorage(context),
        "${profile.endpoint.installation}/${profile.grant}")

    fun read(): Map<AdminCheckKind, AdminCheckRecord> = AdminCheckKind.entries.mapNotNull { kind ->
        runCatching {
            storage.read(key(kind))?.let { value ->
                val json = JSONObject(value)
                kind to AdminCheckRecord(json.getString("summary"), json.getLong("checkedAt"))
            }
        }.getOrNull()
    }.toMap()

    fun rememberSuccess(kind: AdminCheckKind, summary: String?, checkedAt: Long): AdminCheckRecord? {
        if (summary == null) return null
        val record = AdminCheckRecord(summary, checkedAt)
        val value = JSONObject().put("summary", record.summary).put("checkedAt", record.checkedAt).toString()
        storage.write(key(kind), value)
        return record
    }

    fun clear(kinds: Set<AdminCheckKind>) {
        storage.clear(kinds.map(::key))
    }

    private fun key(kind: AdminCheckKind): String = "$scope/${kind.name}"
}

internal fun adminServiceCheck(answer: JSONObject): String? {
    if (answer.optString("state") != "succeeded") return null
    val reply = answer.optJSONObject("reply") ?: return null
    return when (reply.optString("status")) {
        "installed" -> when (reply.opt("active")) {
            true -> "работала"
            false -> "была остановлена"
            else -> null
        }
        "clean" -> "не была установлена"
        else -> null
    }
}

internal fun adminPortCheck(answer: JSONObject, snapshot: PortSnapshot): String? =
    if (answer.optString("state") == "succeeded" && snapshot is PortSnapshot.Loaded)
        "UDP ${snapshot.start}–${snapshot.end}" else null

internal class AdminClientPage(val clients: List<JSONObject>, val next: String?)

internal fun adminClientPage(answer: JSONObject): AdminClientPage? {
    if (answer.optString("state") != "succeeded") return null
    val reply = answer.optJSONObject("reply") ?: return null
    val rows: JSONArray = reply.optJSONArray("clients") ?: return null
    if (!reply.has("next")) return null
    val next = when (val value = reply.opt("next")) {
        JSONObject.NULL -> null
        is String -> value.takeIf { it.matches(vpnClientId) } ?: return null
        else -> return null
    }
    val clients = (0 until rows.length()).map { index ->
        val client = rows.optJSONObject(index) ?: return null
        val id = client.opt("id") as? String ?: return null
        if (!id.matches(vpnClientId) || client.opt("name") !is String ||
            !isClientCount(client.opt("limit")) || !isClientCount(client.opt("sessions"))) return null
        client
    }
    if (next != null && clients.isEmpty()) return null
    return AdminClientPage(clients, next)
}

internal fun adminClientCheck(count: Int, hasMore: Boolean): String =
    if (hasMore) "загружено доступов: $count, есть дополнительные страницы" else "доступов: $count"

private val vpnClientId = Regex("[A-Za-z0-9_-]{22}")

private fun isClientCount(value: Any?): Boolean = (value is Int && value >= 0) ||
    (value is Long && value in 0..Int.MAX_VALUE.toLong())
