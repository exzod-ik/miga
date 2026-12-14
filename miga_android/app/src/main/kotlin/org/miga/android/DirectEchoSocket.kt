package org.miga.android

import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import java.net.InetSocketAddress
import org.miga.core.DirectEcho

internal fun exchangeDirectEcho(service: VpnService, request: DirectEcho): ByteArray? {
    val family = if (request.ipv6) OsConstants.AF_INET6 else OsConstants.AF_INET
    val protocol = if (request.ipv6) OsConstants.IPPROTO_ICMPV6 else OsConstants.IPPROTO_ICMP
    val socket = Os.socket(family, OsConstants.SOCK_DGRAM or OsConstants.SOCK_NONBLOCK, protocol)
    try {
        ParcelFileDescriptor.dup(socket).use { if (!service.protect(it.fd)) return null }
        if (request.ipv6) Os.setsockoptInt(socket, OsConstants.IPPROTO_IPV6, OsConstants.IPV6_UNICAST_HOPS, request.hopLimit)
        else Os.setsockoptInt(socket, OsConstants.IPPROTO_IP, OsConstants.IP_TTL, request.hopLimit)
        val target = request.destination.inet()
        val message = request.message
        if (Thread.currentThread().isInterrupted ||
            Os.sendto(socket, message, 0, message.size, 0, target, 0) != message.size) return null
        val poll = arrayOf(StructPollfd().apply { fd = socket; events = OsConstants.POLLIN.toShort() })
        val deadline = SystemClock.elapsedRealtime() + 4_000
        while (!Thread.currentThread().isInterrupted && SystemClock.elapsedRealtime() < deadline) {
            if (Os.poll(poll, 100) == 0) continue
            if (poll[0].revents.toInt() and OsConstants.POLLIN == 0) return null
            val peer = InetSocketAddress(0)
            val reply = ByteArray(message.size + 1)
            val length = Os.recvfrom(socket, reply, 0, reply.size, 0, peer)
            if (peer.address == target && length == message.size) return reply.copyOf(length)
        }
        return null
    } finally {
        Os.close(socket)
    }
}
