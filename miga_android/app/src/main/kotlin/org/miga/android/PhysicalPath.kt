package org.miga.android

import java.net.InetAddress

internal enum class PhysicalEgress(val label: String) {
    WIFI("wifi"), ETHERNET("ethernet"), CELLULAR("cellular"), UNKNOWN("unknown"),
}

internal data class PhysicalPath(val networkHandle: Long, val egress: PhysicalEgress, val source: InetAddress?)

internal data class PhysicalCandidate(val networkHandle: Long, val egress: PhysicalEgress, val addresses: List<InetAddress>)

internal fun observePhysicalPath(candidates: List<PhysicalCandidate>, source: InetAddress?): PhysicalPath? {
    val matching = if (source == null) emptyList() else candidates.filter { source in it.addresses }
    // IPv4 CLAT source addresses may be absent from public LinkProperties. Only a single
    // candidate makes an unmatched route unambiguous.
    val candidate = if (matching.isEmpty()) candidates.singleOrNull() else matching.singleOrNull()
    return candidate?.let { PhysicalPath(it.networkHandle, it.egress, source) }
}

internal fun PhysicalPath?.requiresRebind(observed: PhysicalPath?): Boolean = observed != null &&
    (this == null || networkHandle != observed.networkHandle || egress != observed.egress ||
        (observed.source != null && source != observed.source))
