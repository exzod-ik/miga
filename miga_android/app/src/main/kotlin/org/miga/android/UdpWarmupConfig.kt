package org.miga.android

internal data class UdpWarmupConfig(
    val count: Int,
    val size: Int,
    val fill: Int,
    val pauseMs: Int,
    val content: Int,
)

internal fun UdpWarmupConfig.normalized() = copy(
    count = when {
        count <= 0 -> 0
        count == 1 -> 1
        else -> 6
    },
    size = size.coerceIn(1, 1400),
    fill = fill and 0xFF,
    pauseMs = pauseMs.coerceIn(0, 1000),
    content = if (content == 1) 1 else 0,
)
