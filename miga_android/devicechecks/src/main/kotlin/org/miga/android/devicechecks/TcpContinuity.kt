package org.miga.android.devicechecks

import android.app.Instrumentation
import android.os.Bundle
import android.os.SystemClock
import java.io.DataInputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

internal class TcpContinuity(private val test: Instrumentation) {
    private val files = test.targetContext.filesDir

    @Synchronized private fun report(value: String) {
        test.sendStatus(1, Bundle().apply { putString("tcp", value) })
    }

    fun run(echo4: InetAddress, local4: InetAddress, echo6: InetAddress, local6: InetAddress, result: Bundle) {
        val pool = Executors.newFixedThreadPool(4)
        try {
            Socket().use { v4 ->
                Socket().use { v6 ->
                    fun stream(family: String, socket: Socket, host: InetAddress, local: InetAddress) = pool.submit(Callable {
                        socket.tcpNoDelay = true
                        socket.soTimeout = 30000
                        socket.connect(InetSocketAddress(host, 42020), 10000)
                        check(socket.localAddress == local)
                        val port = socket.localPort
                        val pending = ArrayBlockingQueue<ByteArray>(180)
                        val writer = pool.submit(Callable {
                            val output = socket.getOutputStream()
                            val random = SecureRandom()
                            var sequence = 0
                            var phase = 0
                            while (sequence < 600) {
                                if (files.resolve("stream.stop").exists()) break
                                if (phase < 2 && files.resolve("stream.${phase + 1}").exists()) phase++
                                val frame = ByteArray(256).also(random::nextBytes)
                                ByteBuffer.wrap(frame).putInt(sequence++).putInt(phase)
                                check(pending.offer(frame))
                                output.write(frame)
                                Thread.sleep(200)
                            }
                            socket.shutdownOutput()
                            sequence
                        })
                        val digest = MessageDigest.getInstance("SHA-256")
                        val input = DataInputStream(socket.getInputStream())
                        val frame = ByteArray(256)
                        val counts = IntArray(3)
                        var received = 0
                        var last = 0L
                        var gap = 0L
                        var longest = 0L
                        while (true) {
                            val first = input.read()
                            if (first < 0) break
                            frame[0] = first.toByte()
                            input.readFully(frame, 1, frame.size - 1)
                            val now = SystemClock.elapsedRealtime()
                            if (last != 0L) gap = maxOf(gap, now - last)
                            longest = maxOf(longest, gap)
                            last = now
                            check(socket.localPort == port && frame.contentEquals(pending.remove()))
                            val header = ByteBuffer.wrap(frame)
                            check(header.int == received++)
                            val phase = header.int
                            digest.update(frame)
                            if (++counts[phase] == 5) {
                                report("$family/$phase/$received/$gap")
                                gap = 0L
                            }
                        }
                        check(writer.get(2, TimeUnit.SECONDS) == received && pending.isEmpty())
                        check(counts.all { it >= 5 })
                        val hash = digest.digest().joinToString("") { "%02x".format(it) }
                        "$received/$hash/$longest"
                    })
                    val first = stream("v4", v4, echo4, local4)
                    val second = stream("v6", v6, echo6, local6)
                    result.putString("stream4", first.get(125, TimeUnit.SECONDS))
                    result.putString("stream6", second.get(125, TimeUnit.SECONDS))
                }
            }
        } finally {
            pool.shutdownNow()
        }
    }
}
