package org.miga.android

internal class V3Recovery(now: Long) {
    enum class Action { NORMAL, WAIT, PROBE, RESTART }

    private var lastCheck = now
    private var verifySince: Long? = null
    private var resumeSince: Long? = null
    private var probeQueued = false
    val verifying get() = verifySince != null || resumeSince != null
    var restart = false
        private set

    fun screenOn(now: Long) {
        if (!verifying && !restart) verifySince = now
    }

    fun replied(now: Long) {
        lastCheck = now
        verifySince = null
        probeQueued = false
        restart = false
    }

    fun resuming(now: Long) {
        if (resumeSince == null) resumeSince = now
    }

    fun resumed(now: Long) {
        resumeSince = null
        replied(now)
    }

    fun resumeFailed(now: Long) {
        resumeSince = null
        if (verifySince == null) verifySince = now
    }

    fun probeSent() {
        probeQueued = true
    }

    fun check(now: Long): Action {
        val gap = now - lastCheck
        if (gap >= 600_000) restart = true
        if (gap >= 60_000) {
            verifySince = now
            probeQueued = false
        }
        lastCheck = now
        val resume = resumeSince
        val since = verifySince
        val timeout = if (resume != null) 10_000 else 2_250
        if ((resume != null && now - resume >= 35_000) || (since != null && now - since >= timeout))
            restart = true
        return when {
            restart -> Action.RESTART
            resume != null || probeQueued -> Action.WAIT
            since != null -> Action.PROBE
            else -> Action.NORMAL
        }
    }
}
