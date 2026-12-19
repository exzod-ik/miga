package org.miga.core

class SessionShutdown<T : Any> {
    var stopping = false
        private set
    private var restart: T? = null
    private var revoked = false

    fun begin(revoke: Boolean): Boolean {
        restart = null
        revoked = revoked || revoke
        if (stopping) return false
        stopping = true
        return true
    }

    fun enqueue(value: T) {
        check(stopping)
        if (!revoked) restart = value
    }

    fun finish(success: Boolean): T? {
        check(stopping)
        val next = restart.takeIf { success && !revoked }
        restart = null
        if (next != null) stopping = false
        return next
    }
}
