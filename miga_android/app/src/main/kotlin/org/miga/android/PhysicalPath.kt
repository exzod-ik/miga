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
    // CLAT source addresses can be absent from public LinkProperties. The Linux stacked
    // interface is named v4-<underlying>; trust it only for a unique advertised interface.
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

// The periodic physical-path check runs every 5 s. Requiring the new outbound address to
// stay unchanged for 10 s (three consecutive checks) keeps DHCP-renew and IPv6-privacy
// flaps from churning the authenticated session, while a real change rebinds within 10-15 s.
internal const val PHYSICAL_ADDRESS_SETTLE_MILLIS = 10_000L

/**
 * Decides when an observed physical path requires rebinding the session sockets.
 *
 * A different network handle or transport type is reported on the first observation:
 * the route has already changed, and waiting would only prolong a dead data path.
 * A change of the outbound source address alone (DHCP renew, IPv6 privacy) keeps the
 * same network, so it is reported only after [settleMillis] of a stable new address.
 * A missing observation (UNKNOWN) is not a decision at all: [path] is kept and the
 * caller measures again instead of treating the transient state as the new path.
 *
 * The caller serializes access; ProtocolV2Transport calls it under its socket lock.
 */
internal class PhysicalPathRebindGate(private val settleMillis: Long = PHYSICAL_ADDRESS_SETTLE_MILLIS) {
    private var confirmed: PhysicalPath? = null
    private var pendingAddress: InetAddress? = null
    private var pendingSince = 0L

    val path: PhysicalPath? get() = confirmed

    fun confirm(path: PhysicalPath?) {
        // A probe that could not name a path is not evidence that the confirmed path changed:
        // forgetting it here would make the next successful probe look like a new network and
        // trigger a redundant rebind. Only a real observation replaces the confirmed path.
        if (path == null) return
        confirmed = path
        clearPending()
    }

    fun requiresRebind(observed: PhysicalPath?, now: Long): Boolean {
        if (observed == null) return false
        val current = confirmed ?: return true
        // The probe either could not name a source or named the confirmed one, so the
        // confirmed address did not change; do not start a settle window for it.
        if (!current.requiresRebind(observed)) {
            clearPending()
            return false
        }
        // A different network handle or transport type is the route itself changing.
        if (current.networkHandle != observed.networkHandle || current.egress != observed.egress) {
            clearPending()
            return true
        }
        // There was no confirmed address to compare with, so the old rule decides.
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

/**
 * Repeats a physical route measurement while it cannot name a route. Right after a
 * network switch the probe can transiently return no source; freezing that as
 * "not cellular" would configure the rebound session with the wrong mobile policy.
 * Returns the first successful measurement, or null if every attempt failed.
 */
internal fun <T : Any> retryPhysicalMeasurement(attempts: Int, retryDelayMillis: Long,
                                                pause: (Long) -> Unit, measure: () -> T?): T? {
    require(attempts > 0) { "attempts must be positive" }
    for (attempt in 1..attempts) {
        measure()?.let { return it }
        if (attempt < attempts) pause(retryDelayMillis)
    }
    return null
}
