package org.miga.android

import java.net.InetAddress

internal enum class PhysicalEgress(val label: String) {
    WIFI("wifi"), ETHERNET("ethernet"), CELLULAR("cellular"), UNKNOWN("unknown"),
}

internal data class PhysicalPath(val networkHandle: Long, val egress: PhysicalEgress, val source: InetAddress?)

internal data class PhysicalCandidate(val networkHandle: Long, val egress: PhysicalEgress,
                                      val addresses: List<InetAddress>, val interfaceName: String? = null)

internal fun observePhysicalPath(candidates: List<PhysicalCandidate>, source: InetAddress?, sourceInterface: String? = null): PhysicalPath? {
    val matching = if (source == null) emptyList() else candidates.filter { source in it.addresses }
    val byInterface = sourceInterface?.let { name -> candidates.filter {
        it.interfaceName?.let { base -> name == base || name == "v4-$base" } == true
    } }.orEmpty()
    val candidate = when {
        matching.size == 1 -> matching.single()
        byInterface.isNotEmpty() -> byInterface.singleOrNull()?.takeIf { matching.isEmpty() || it in matching }
        matching.isEmpty() -> candidates.singleOrNull()
        else -> null
    }
    return candidate?.let { PhysicalPath(it.networkHandle, it.egress, source) }
}

internal fun PhysicalPath?.requiresRebind(observed: PhysicalPath?): Boolean = observed != null &&
    (this == null || networkHandle != observed.networkHandle || egress != observed.egress ||
        (observed.source != null && source != observed.source))

internal const val PHYSICAL_ADDRESS_SETTLE_MILLIS = 10_000L

internal class PhysicalPathRebindGate(private val settleMillis: Long = PHYSICAL_ADDRESS_SETTLE_MILLIS) {
    private var confirmed: PhysicalPath? = null
    private var pendingAddress: InetAddress? = null
    private var pendingSince = 0L
    private var configuredPathUnknown = false

    val path: PhysicalPath? get() = confirmed

    fun confirm(path: PhysicalPath?) {
        configuredPathUnknown = path == null
        clearPending()
        if (path == null) return
        confirmed = path
    }

    fun requiresBoundRebind(bound: Long, target: Long, observed: PhysicalPath?, now: Long): Boolean {
        if (target != bound) return true
        val matched = observed?.takeIf { it.networkHandle == target }
        if (matched != null && (configuredPathUnknown || confirmed?.networkHandle != bound)) {
            confirm(matched)
            return false
        }
        return requiresRebind(matched, now)
    }

    fun requiresRebind(observed: PhysicalPath?, now: Long): Boolean {
        if (observed == null) {
            clearPending()
            return false
        }
        if (configuredPathUnknown) return true
        val current = confirmed ?: return true
        if (!current.requiresRebind(observed)) {
            clearPending()
            return false
        }
        if (current.networkHandle != observed.networkHandle || current.egress != observed.egress) {
            clearPending()
            return true
        }
        if (current.source == null) {
            clearPending()
            return true
        }
        if (observed.source != pendingAddress) {
            pendingAddress = observed.source
            pendingSince = now
            return false
        }
        return now - pendingSince >= settleMillis
    }

    private fun clearPending() {
        pendingAddress = null
        pendingSince = 0L
    }
}

internal fun <T : Any> retryPhysicalMeasurement(attempts: Int, retryDelayMillis: Long,
                                                pause: (Long) -> Unit, measure: () -> T?): T? {
    require(attempts > 0) { "attempts must be positive" }
    for (attempt in 1..attempts) {
        measure()?.let { return it }
        if (attempt < attempts) pause(retryDelayMillis)
    }
    return null
}
