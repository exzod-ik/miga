package org.miga.core

import java.util.concurrent.TimeUnit

class ShutdownDeadline(timeoutMillis: Long = 1500L) {
    private val end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis)
    fun remainingNanos(): Long = (end - System.nanoTime()).coerceAtLeast(0L)

    fun await(thread: Thread) {
        if (thread === Thread.currentThread()) return
        val left = remainingNanos()
        if (left > 0) TimeUnit.NANOSECONDS.timedJoin(thread, left)
        check(!thread.isAlive) { "Thread did not finish: ${thread.name}" }
    }
}
