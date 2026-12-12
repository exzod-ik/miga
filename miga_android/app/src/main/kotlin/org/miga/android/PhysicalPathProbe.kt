package org.miga.android

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import android.util.Log
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope

internal class PhysicalPathProbe(private val context: Context, profile: ServerSession) {
    private val server = InetAddress.getByAddress(profile.serverAddress.split('.').map { it.toInt().toByte() }.toByteArray())
    private val routeProbePort = profile.firstPort

    private fun physicalEgress(target: Network): PhysicalPath? {
        val manager = context.getSystemService(ConnectivityManager::class.java) ?: return null
        return try {
            val source = protectedRouteSource(target)
            val candidates = manager.availableNetworks().mapNotNull { candidate ->
                val caps = manager.getNetworkCapabilities(candidate) ?: return@mapNotNull null
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
                    !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@mapNotNull null
                val egress = when {
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> PhysicalEgress.WIFI
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> PhysicalEgress.ETHERNET
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> PhysicalEgress.CELLULAR
                    else -> PhysicalEgress.UNKNOWN
                }
                val link = manager.getLinkProperties(candidate)
                val addresses = link?.linkAddresses?.map { it.address }.orEmpty()
                PhysicalCandidate(candidate.networkHandle, egress, addresses, link?.interfaceName)
            }
            val sourceInterface = source?.let { runCatching { NetworkInterface.getByInetAddress(it)?.name }.getOrNull() }
            observePhysicalPath(candidates, source, sourceInterface)
        } catch (_: Exception) {
            null
        }
    }

    fun measure(target: Network): PhysicalPath? =
        retryPhysicalMeasurement(3, 100,
            { SystemClock.sleep(it) }) { physicalEgress(target) }

    private fun protectedRouteSource(target: Network): InetAddress? {
        return try {
            val service = context as? VpnService
            val socket = Os.socket(OsConstants.AF_INET, OsConstants.SOCK_DGRAM, 0)
            try {
                ParcelFileDescriptor.dup(socket).use { fd ->
                    if ((service ?: MigaVpnService.current)?.protect(fd.fd) == false) return null
                    if (service == null) target.bindSocket(fd.fileDescriptor)
                    else if (BIND_TO_NETWORK) runCatching { target.bindSocket(fd.fileDescriptor) }
                    Os.connect(fd.fileDescriptor, server, routeProbePort)
                    (Os.getsockname(fd.fileDescriptor) as? InetSocketAddress)?.address
                        ?.takeUnless { it.isAnyLocalAddress }
                }
            } finally {
                Os.close(socket)
            }
        } catch (error: Exception) {
            Log.i("MigaUdpBuffer", "UDP route source lookup unavailable (${error.javaClass.simpleName})")
            null
        }
    }
}

internal suspend fun measurePhysicalPaths(profiles: Map<String, ServerSession>, measure: (ServerSession) -> PhysicalPath?) =
    coroutineScope {
        profiles.map { (id, profile) -> async(Dispatchers.IO) { id to measure(profile) } }.awaitAll().toMap()
    }
