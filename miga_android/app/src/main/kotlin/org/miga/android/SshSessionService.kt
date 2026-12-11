package org.miga.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.IBinder
import android.os.PowerManager
import android.os.SystemClock
import androidx.compose.runtime.mutableStateMapOf
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal class SshSessionService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var wakeLock: PowerManager.WakeLock? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP) {
            generation++
            closeConnections()
            stopSelf()
            return START_NOT_STICKY
        }
        startForeground(NOTIFICATION_ID, notification())
        if (wakeLock == null) {
            wakeLock = getSystemService(PowerManager::class.java).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "MIGA:SSH")
                .also { it.acquire() }
            scope.launch {
                while (isActive) {
                    delay(1000)
                    requested.toMap().forEach { (id, target) -> retryIfDisconnected(id, target) }
                    if (pending == 0 && requested.isEmpty() && connections.values.none { it.connected }) {
                        stopSelf()
                        break
                    }
                }
            }
        }
        return START_NOT_STICKY
    }

    private fun retryIfDisconnected(id: String, target: Target) {
        if (connections[id]?.connected == true || target.opening || SystemClock.elapsedRealtime() < target.nextTry) return
        target.opening = true
        scope.launch {
            try {
                withContext(NonCancellable) {
                    val session = target.open()
                    if (requested[id] === target) {
                        connections.put(id, session)?.close()
                        target.failures = 0
                    } else session.close()
                }
            } catch (_: VpsAccess.HostKeyChanged) {
                if (requested[id] === target) disconnect(id)
            } catch (_: VpsAccess.UnknownHostKey) {
                if (requested[id] === target) disconnect(id)
            } catch (_: VpsAccess.AuthenticationRejected) {
                if (requested[id] === target) disconnect(id)
            } catch (_: Exception) {
                target.failures = (target.failures + 1).coerceAtMost(3)
            } finally {
                target.opening = false
                target.nextTry = SystemClock.elapsedRealtime() + (5_000L shl target.failures)
            }
        }
    }

    override fun onDestroy() {
        scope.cancel()
        generation++
        closeConnections()
        wakeLock?.release()
        wakeLock = null
        super.onDestroy()
    }

    private fun notification(): Notification {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, "SSH-подключения MIGA", NotificationManager.IMPORTANCE_LOW))
        val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        val open = PendingIntent.getActivity(this, NOTIFICATION_ID, Intent(this, MainActivity::class.java), flags)
        val stop = PendingIntent.getService(this, NOTIFICATION_ID,
            Intent(this, SshSessionService::class.java).setAction(STOP), flags)
        return Notification.Builder(this, CHANNEL).setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("SSH-подключение MIGA").setContentIntent(open).setOngoing(true)
            .addAction(Notification.Action.Builder(null, "Отключить SSH", stop).build()).build()
    }

    private class Target(val open: suspend () -> VpsAccess.Connection) {
        var opening = false
        var failures = 0
        var nextTry = 0L
    }

    companion object {
        private const val CHANNEL = "miga_ssh"
        private const val STOP = "org.miga.android.STOP_SSH"
        private const val NOTIFICATION_ID = 204
        internal val connections = mutableStateMapOf<String, VpsAccess.Connection>()
        private val requested = mutableStateMapOf<String, Target>()
        private var pending = 0
        private var generation = 0L

        internal fun begin(context: Context): Long {
            ContextCompat.startForegroundService(context, Intent(context, SshSessionService::class.java))
            pending++
            return generation
        }

        internal fun finish() { pending-- }

        internal fun replace(id: String, session: VpsAccess.Connection, lease: Long,
                             reconnect: suspend () -> VpsAccess.Connection) {
            if (lease != generation) {
                session.close()
                throw IllegalStateException("SSH отключён")
            }
            connections.put(id, session)?.close()
            requested[id] = Target(reconnect)
        }

        internal fun isRequested(id: String): Boolean = requested.containsKey(id)

        internal fun retryOnResume() {
            requested.forEach { (id, target) ->
                if (connections[id]?.connected != true) target.nextTry = 0L
            }
        }

        internal fun disconnect(id: String) {
            requested.remove(id)
            connections.remove(id)?.close()
        }

        private fun closeConnections() {
            requested.clear()
            connections.values.toList().forEach { it.close() }
            connections.clear()
        }
    }
}
