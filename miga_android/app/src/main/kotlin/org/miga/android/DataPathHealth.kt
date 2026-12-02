package org.miga.android

internal class DataPathHealth {
    private var generation = 0L
    private var unansweredSince: Long? = null
    private var lastSend = 0L
    private var deadline: Long? = null
    private var failures = 0
    private var lastEscalation = 0L

    fun sent(now: Long) {
        lastSend = now
        if (unansweredSince == null) unansweredSince = now
    }

    fun replied() {
        unansweredSince = null
        deadline = null
        failures = 0
    }

    fun usePath(path: Long) {
        if (generation == path) return
        generation = path
        replied()
    }

    fun noResponse(now: Long): Boolean = unansweredSince?.let { now - it > 15_000 } == true

    fun check(now: Long, probe: () -> Boolean): Boolean {
        // The server pins the client endpoint at BIND, so a carrier translation change stops the
        // downlink while the uplink keeps working. A few unanswered data probes are the only
        // reliable signal of that, and they must trigger a re-bind.
        val since = unansweredSince ?: return false
        if (now - lastSend >= 60_000) {
            replied()
            return false
        }
        if (generation == 0L || now - since < 15_000) return false
        deadline?.let {
            if (now < it) return false
            deadline = null
            if (++failures >= 3) {
                replied()
                // Never cycle the transport more than once every 15 s: while the downlink is
                // broken the churn only creates new sockets, ports and firewall rules.
                if (lastEscalation != 0L && now - lastEscalation < 15_000) return false
                lastEscalation = now
                return true
            }
        }
        if (probe()) deadline = now + 5_000
        return false
    }
}
