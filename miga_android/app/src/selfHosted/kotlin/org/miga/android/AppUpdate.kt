package org.miga.android

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import androidx.core.content.ContextCompat
import androidx.core.content.IntentCompat
import kotlinx.coroutines.*
import org.json.JSONObject
import java.io.File
import java.net.URI
import java.security.MessageDigest
import javax.net.ssl.HttpsURLConnection

internal val Context.updatePrefs get() = getSharedPreferences("app_updates", Context.MODE_PRIVATE)

internal fun Context.cancelUpdateResume() {
    if (updatePrefs.contains("resume")) updatePrefs.edit().remove("resume").apply()
}

internal data class AppUpdate(val version: String, val url: String, val size: Long, val hash: String, val changes: String) {
    companion object {
        private fun number(value: String): Long {
            require(value.matches(Regex("""(0|[1-9][0-9]{0,4})(\.(0|[1-9][0-9]{0,4})){2}""")))
            return value.split('.').fold(0L) { n, part -> n * 100000 + part.toLong() }
        }

        fun parse(body: String, current: String): AppUpdate? {
            val root = JSONObject(body)
            require(root.has("update")) { "Источник не поддерживает проверку обновлений" }
            if (root.isNull("update")) return null
            val item = root.getJSONObject("update")
            val release = AppUpdate(item.getString("version"), item.getString("url"), item.getLong("size"),
                item.getString("sha256").lowercase(), item.getString("changes"))
            require(release.size in 1L..536870912L && release.hash.matches(Regex("[0-9a-f]{64}")) &&
                release.changes.length <= 32768 && release.url.length <= 1024 && validLink(URI(release.url)))
            return release.takeIf { number(it.version) > number(current.removeSuffix("-qa")) }
        }

        private fun validLink(uri: URI) = uri.scheme == "https" && uri.host != null && uri.userInfo == null && uri.fragment == null
    }

    private suspend fun download(file: File, report: (Int) -> Unit) {
        var uri = URI(url)
        repeat(6) {
            require(validLink(uri))
            val connection = uri.toURL().openConnection() as HttpsURLConnection
            try {
                connection.instanceFollowRedirects = false
                connection.readTimeout = 30000
                connection.connectTimeout = 15000
                connection.setRequestProperty("Accept-Encoding","identity")
                if (connection.responseCode in listOf(301,302,303,307,308)) {
                    uri = uri.resolve(requireNotNull(connection.getHeaderField("Location")))
                    return@repeat
                }
                require(connection.responseCode == 200 && connection.contentLengthLong in listOf(-1L,size))
                connection.inputStream.use { input ->
                    file.outputStream().use { output ->
                        val buf = ByteArray(65536)
                        var total = 0L
                        var last = -1
                        while (true) {
                            currentCoroutineContext().ensureActive()
                            val read = input.read(buf)
                            if (read < 0) break
                            total += read
                            require(total <= size)
                            output.write(buf,0,read)
                            val percent = (total * 100 / size).toInt()
                            if (last != percent) withContext(Dispatchers.Main) { report(percent); last = percent }
                        }
                        require(total == size)
                    }
                }
                return
            } finally { connection.disconnect() }
        }
        error("Слишком много перенаправлений")
    }

    suspend fun prepare(context: Context, report: (Int) -> Unit): File = withContext(Dispatchers.IO) {
        val file = File(context.cacheDir,"miga-update.apk")
        val prefs = context.updatePrefs
        if (!file.isFile || prefs.getString("download",null) != hash) {
            val part = File.createTempFile("update-", ".part", context.cacheDir)
            try {
                withTimeout(900000) { download(part,report) }
                check(part.renameTo(file))
                prefs.edit().putString("download",hash).apply()
            } finally { part.delete() }
        }
        withContext(Dispatchers.Main) { report(-1) }
        try {
            val digest = MessageDigest.getInstance("SHA-256")
            file.inputStream().use { input ->
                val buffer = ByteArray(65536)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    digest.update(buffer,0,n)
                }
            }
            check(file.length() == size && digest.digest().joinToString("") { "%02x".format(it) } == hash)
            val pm = context.packageManager
            val flags = PackageManager.GET_SIGNING_CERTIFICATES
            val old = pm.getPackageInfo(context.packageName,flags)
            val apk = checkNotNull(pm.getPackageArchiveInfo(file.absolutePath,flags))
            fun keys(info: PackageInfo) = checkNotNull(info.signingInfo).apkContentsSigners.toSet()
            check(apk.packageName == context.packageName && apk.versionName == version && apk.longVersionCode > old.longVersionCode &&
                keys(old).isNotEmpty() && keys(old) == keys(apk))
            file
        } catch (error: Exception) {
            file.delete()
            throw IllegalStateException("Проверка APK не пройдена. Проверьте версию, подпись и контрольную сумму.",error)
        }
    }

    suspend fun install(context: Context, file: File, canInstall: () -> Boolean) = withContext(Dispatchers.IO) {
        val installer = context.packageManager.packageInstaller
        val lastSession = context.updatePrefs.getInt("session",-1)
        check(lastSession < 0 || installer.getSessionInfo(lastSession) == null) { "Установка уже запущена" }
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(context.packageName)
            setSize(size)
            if (Build.VERSION.SDK_INT >= 31) setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_REQUIRED)
        }
        val id = installer.createSession(params)
        try {
            installer.openSession(id).use { session ->
                session.openWrite("base.apk",0,size).use { output ->
                    file.inputStream().use { it.copyTo(output) }
                    session.fsync(output)
                }
                val callback = Intent(context, UpdateReceiver::class.java).setAction(UpdateReceiver.RESULT)
                val flags = PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
                val sender = PendingIntent.getBroadcast(context,id,callback,flags).intentSender
                withContext(Dispatchers.Main) {
                    check(canInstall()) { "Сначала завершите операции и примените изменения" }
                    check(context.updatePrefs.edit().putInt("session",id).putString("target", version)
                        .putBoolean("resume",tunnelOn(VpnState.status.value.phase)).commit())
                    session.commit(sender)
                }
            }
        } catch (failure: Exception) {
            runCatching { installer.abandonSession(id) }
            context.updatePrefs.edit().remove("session").remove("target").remove("resume").apply()
            throw failure
        }
    }
}

class UpdateReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val prefs = context.updatePrefs
        if (intent.action == RESULT) {
            if (intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID,-1) != prefs.getInt("session",-2)) return
            when (intent.getIntExtra(PackageInstaller.EXTRA_STATUS,PackageInstaller.STATUS_FAILURE)) {
                PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                    val prompt = IntentCompat.getParcelableExtra(intent,Intent.EXTRA_INTENT,Intent::class.java)
                    if (prompt != null && runCatching { context.startActivity(prompt.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }.isSuccess) return
                }
                PackageInstaller.STATUS_SUCCESS -> return
            }
            prefs.edit().remove("session").remove("target").remove("resume").apply()
            android.widget.Toast.makeText(context,"Обновление отменено или не установлено",android.widget.Toast.LENGTH_LONG).show()
            return
        }
        if (intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        val resume = prefs.getBoolean("resume",false) && prefs.getString("target",null) ==
            context.packageManager.getPackageInfo(context.packageName,0).versionName
        prefs.edit().remove("target").remove("resume").remove("session").remove("download").remove("last").remove("body").apply()
        File(context.cacheDir,"miga-update.apk").delete()
        if (!resume || runCatching { VpnService.prepare(context) == null }.getOrDefault(false).not()) return
        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            val id = android.os.SystemClock.elapsedRealtimeNanos()
            try {
                val repository = SettingsRepository(DataStoreSettings(context),KeystoreSecretStore(context)) { false }
                val apps = context.packageManager.getInstalledApplications(0).mapTo(HashSet()) { it.packageName }
                val settings = repository.snapshot(apps,DirectSupport.available(context))
                withContext(Dispatchers.Main) {
                    if (VpnService.prepare(context) != null || MigaVpnService.current != null ||
                        editsLocked(VpnState.status.value.phase)) return@withContext
                    PendingSession.put(id, settings)
                    ContextCompat.startForegroundService(context,Intent(context,MigaVpnService::class.java)
                        .putExtra(MigaVpnService.EXTRA_REQUEST_ID,id))
                }
            } catch (_: Exception) {
                PendingSession.discard(id)
                VpnState.update(Phase.UNAVAILABLE,"Не удалось восстановить VPN после обновления")
            } finally { pending.finish() }
        }
    }

    companion object {
        const val RESULT = "org.miga.android.UPDATE_RESULT"
    }
}
