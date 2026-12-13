package org.miga.android

import android.content.Context
import android.provider.Settings
import android.webkit.CookieManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.net.URL
import java.security.MessageDigest
import javax.net.ssl.HttpsURLConnection

internal class CatalogImports {
    data class Receipt(val source: String, val id: Long, val key: String)

    private val pending = mutableMapOf<String, Receipt>()
    private val delivery = Mutex()

    fun stage(list: RuleList, key: String) {
        if (validKey(key) && list.remoteId > 0 && RuleList.validSource(list.source))
            pending[list.id] = Receipt(list.source, list.remoteId, key)
    }

    fun discard() = pending.clear()

    fun committed(lists: List<RuleList>): List<Receipt> {
        val receipts = lists.mapNotNull { list ->
            pending[list.id]?.takeIf { it.id == list.remoteId && it.source == list.source }
        }
        discard()
        return receipts
    }

    suspend fun enqueue(context: Context, receipts: List<Receipt>) = withContext(Dispatchers.IO) {
        val edit = context.getSharedPreferences(STORE, Context.MODE_PRIVATE).edit()
        receipts.forEach { edit.putString(it.key, it.id.toString() + "\n" + it.source) }
        edit.commit()
    }

    suspend fun deliver(context: Context) = withContext(Dispatchers.IO) {
        delivery.withLock {
            val store = context.getSharedPreferences(STORE, Context.MODE_PRIVATE)
            for ((key, value) in store.all) {
                if (!validKey(key) || value !is String) continue
                val source = value.substringAfter('\n')
                val id = value.substringBefore('\n').toLongOrNull() ?: continue
                if (id <= 0 || !RuleList.validSource(source)) continue
                val sent = runCatching {
                    val device = Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
                    if (device.isNullOrEmpty()) return@runCatching false
                    val body = "action=import&id=$id&key=$key&device=" + fingerprint(key, device)
                    val connection = URL("$source/api.php").openConnection() as HttpsURLConnection
                    try {
                        connection.sslSocketFactory = CatalogTls.factory(context.cacheDir)
                        connection.requestMethod = "POST"
                        connection.instanceFollowRedirects = false
                        connection.connectTimeout = 5000
                        connection.readTimeout = 5000
                        connection.doOutput = true
                        connection.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
                        CookieManager.getInstance().getCookie(source)?.takeIf { it.isNotEmpty() }
                            ?.let { connection.setRequestProperty("Cookie", it) }
                        connection.outputStream.use { it.write(body.toByteArray()) }
                        connection.responseCode in listOf(204, 400, 404, 410)
                    } finally { connection.disconnect() }
                }.getOrDefault(false)
                if (sent) store.edit().remove(key).apply()
            }
        }
    }

    companion object {
        private const val STORE = "pending_rule_imports"
        private val keyPattern = Regex("[a-f0-9]{64}")
        fun validKey(value: String) = keyPattern.matches(value)
        fun fingerprint(key: String, device: String): String =
            MessageDigest.getInstance("SHA-256").digest("miga-import-v1:android:$key:$device".toByteArray())
                .joinToString("") { "%02x".format(it) }
    }
}
