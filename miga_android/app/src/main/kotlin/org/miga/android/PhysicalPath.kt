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
