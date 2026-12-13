package org.miga.core

import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalDirectSocksTest {
    private val loopback = InetAddress.getByName("127.0.0.1")
    private val username = "local-test-user-1"
    private val password = "local-test-pass-1"
    private val factory = object : DirectSocketFactory {
        override fun tcp() = Socket()
        override fun udp() = DatagramSocket()
    }

    private fun handshake(proxy: LocalDirectSocks): Socket {
        val socket = Socket(loopback, proxy.port)
        socket.soTimeout = 3_000
        val out = socket.getOutputStream()
        val input = DataInputStream(socket.getInputStream())
        out.write(byteArrayOf(5, 1, 2))
        assertArrayEquals(byteArrayOf(5, 2), ByteArray(2).also(input::readFully))
        out.write(byteArrayOf(1, username.length.toByte()) + username.toByteArray() +
            byteArrayOf(password.length.toByte()) + password.toByteArray())
        assertArrayEquals(byteArrayOf(1, 0), ByteArray(2).also(input::readFully))
        return socket
    }

    private fun request(socket: Socket, command: Int, port: Int): Int {
        socket.getOutputStream().write(byteArrayOf(5, command.toByte(), 0, 1, 127, 0, 0, 1,
            (port ushr 8).toByte(), port.toByte()))
        val reply = ByteArray(10)
        DataInputStream(socket.getInputStream()).readFully(reply)
        assertEquals(5, reply[0].toInt())
        assertEquals(0, reply[1].toInt())
        return ((reply[8].toInt() and 255) shl 8) or (reply[9].toInt() and 255)
    }

    @Test fun tcpConnectForwardsRealBytesInBothDirections() {
        ServerSocket(0, 1, loopback).use { echo ->
            val worker = thread {
                echo.accept().use { connection ->
                    val bytes = ByteArray(5)
                    DataInputStream(connection.getInputStream()).readFully(bytes)
                    connection.getOutputStream().write(bytes.reversedArray())
                }
            }
            LocalDirectSocks(factory, username, password, allowLoopbackForTests = true).use { proxy ->
                handshake(proxy).use { client ->
                    request(client, 1, echo.localPort)
                    client.getOutputStream().write("hello".toByteArray())
                    val response = ByteArray(5)
                    DataInputStream(client.getInputStream()).readFully(response)
                    assertEquals("olleh", response.toString(Charsets.UTF_8))
                    assertEquals(1, proxy.tcpConnections.get())
                }
            }
            worker.join(3_000)
            assertTrue(!worker.isAlive)
        }
    }

    @Test fun udpAssociateHandlesUnconnectedDatagramsAndReturnPackets() {
        DatagramSocket(0, loopback).use { echo ->
            echo.soTimeout = 3_000
            val worker = thread {
                val packet = DatagramPacket(ByteArray(128), 128)
                echo.receive(packet)
                echo.send(DatagramPacket(packet.data, packet.length, packet.address, packet.port))
            }
            LocalDirectSocks(factory, username, password, allowLoopbackForTests = true).use { proxy ->
                handshake(proxy).use { control ->
                    val relayPort = request(control, 3, 0)
                    DatagramSocket(0, loopback).use { udp ->
                        udp.soTimeout = 3_000
                        val payload = "udp-echo".toByteArray()
                        val header = byteArrayOf(0, 0, 0, 1, 127, 0, 0, 1,
                            (echo.localPort ushr 8).toByte(), echo.localPort.toByte())
                        val bytes = header + payload
                        udp.send(DatagramPacket(bytes, bytes.size, loopback, relayPort))
                        val reply = DatagramPacket(ByteArray(128), 128)
                        udp.receive(reply)
                        assertArrayEquals(payload, reply.data.copyOfRange(10, reply.length))
                        assertEquals(1, proxy.udpPackets.get())
                    }
                }
            }
            worker.join(3_000)
            assertTrue(!worker.isAlive)
        }
    }

    @Test fun ipv6TcpAndUdpUseFullSocksAddresses() {
        val address = InetAddress.getByName("::1")
        fun endpoint(port: Int) = byteArrayOf(4) + address.address + byteArrayOf((port ushr 8).toByte(), port.toByte())
        LocalDirectSocks(factory, username, password, allowLoopbackForTests = true).use { proxy ->
            ServerSocket(0, 1, address).use { listener ->
                listener.soTimeout = 3000
                handshake(proxy).use { client ->
                    client.getOutputStream().write(byteArrayOf(5, 1, 0) + endpoint(listener.localPort))
                    val reply = ByteArray(10)
                    DataInputStream(client.getInputStream()).readFully(reply)
                    assertEquals(0, reply[1].toInt())
                    listener.accept().use { remote ->
                        remote.soTimeout = 3000
                        client.getOutputStream().write(79)
                        assertEquals(79, remote.getInputStream().read())
                        remote.getOutputStream().write(80)
                        assertEquals(80, client.getInputStream().read())
                    }
                }
            }
            DatagramSocket(0, address).use { remote ->
                remote.soTimeout = 3000
                handshake(proxy).use { control ->
                    val port = request(control, 3, 0)
                    DatagramSocket(0, loopback).use { udp ->
                        udp.soTimeout = 3000
                        val bytes = byteArrayOf(0, 0, 0) + endpoint(remote.localPort) + byteArrayOf(42)
                        udp.send(DatagramPacket(bytes, bytes.size, loopback, port))
                        val received = DatagramPacket(ByteArray(128), 128)
                        remote.receive(received)
                        assertEquals(1, received.length)
                        remote.send(received)
                        val reply = DatagramPacket(ByteArray(128), 128)
                        udp.receive(reply)
                        assertArrayEquals(bytes, reply.data.copyOf(reply.length))
                    }
                }
            }
        }
    }

    @Test fun sessionLimitAndCloseAreFinite() {
        LocalDirectSocks(factory, username, password, maxSessions = 1, idleMillis = 1_000,
            allowLoopbackForTests = true).use { proxy ->
            handshake(proxy).use { first ->
                Socket(loopback, proxy.port).use { second ->
                    second.soTimeout = 3_000
                    assertEquals(-1, second.getInputStream().read())
                }
                assertTrue(proxy.refused.get() >= 1)
                first.close()
            }
        }
    }

    @Test fun stopClosesOpenUdpAssociationAndRejectsNewConnections() {
        val sending = CountDownLatch(1)
        val closed = CountDownLatch(1)
        val failedSend = CountDownLatch(1)
        val blocking = object : DirectSocketFactory by factory {
            override fun udp() = object : DatagramSocket(0, loopback) {
                override fun send(packet: DatagramPacket) {
                    sending.countDown()
                    if (closed.await(3, TimeUnit.SECONDS) && isClosed) {
                        failedSend.countDown()
                        throw SocketException("Socket closed")
                    }
                }

                override fun close() {
                    super.close()
                    closed.countDown()
                }
            }
        }
        val proxy = LocalDirectSocks(blocking, username, password, allowLoopbackForTests = true)
        val control = handshake(proxy)
        try {
            val relayPort = request(control, 3, 0)
            DatagramSocket(0, loopback).use { udp ->
                val request = byteArrayOf(0, 0, 0, 1, 127, 0, 0, 1, 0, 80, 42)
                udp.send(DatagramPacket(request, request.size, loopback, relayPort))
                assertTrue(sending.await(2, TimeUnit.SECONDS))
                proxy.close()
                assertTrue(failedSend.await(1, TimeUnit.SECONDS))
                assertEquals(0, proxy.udpPackets.get())
            }
            assertEquals(-1, control.getInputStream().read())
            assertTrue(proxy.runCatchingClosed())
        } finally { control.close(); proxy.close() }
    }

    private fun LocalDirectSocks.runCatchingClosed(): Boolean =
        runCatching { Socket(loopback, port).use { } }.isFailure
}
