package org.miga.core

import java.io.Closeable
import java.io.IOException
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

fun interface ConnectionOwnerResolver { fun ownerUid(flow: FlowKey): Int }

interface DirectPacketStack : Closeable {
    /** Must use a bounded queue and return false when it cannot accept a packet. */
    fun send(packet: ByteArray): Boolean
    fun close(deadline: ShutdownDeadline) = close()
}

data class DirectCounters(
    val sent: Long = 0,
    val received: Long = 0,
    val unavailable: Long = 0,
    val queueDrops: Long = 0,
    val ambiguousOwner: Long = 0,
    val serverUnavailable: Long = 0,
    val rejectedReplies: Long = 0,
)

data class ServerTransport(
    val profileId: String,
    val generation: Long,
    val transport: DatagramTransport,
    val codec: SessionCodec,
    val serverIp: Int,
)

/** One TUN reader and writer. UDP readers only enqueue tagged datagrams. */
class MultiTunnelEngine(
    private val device: PacketDevice,
    private val owner: ConnectionOwnerResolver,
    private val uidProfiles: Map<Int, String?>,
    private val dnsProfileId: String,
    private val clock: Clock,
    private val onStats: (String, Long, TunnelStats) -> Unit,
    private val onFailure: (String, Long) -> Unit,
    private val onFatal: () -> Unit = {},
    queueCapacity: Int = 128,
    private val maxFlows: Int = 4096,
    private val flowTtlMillis: Long = 120_000,
    rules: StaticIpv4RuleSet = StaticIpv4RuleSet(emptyList()),
    private val allowDirect: Boolean = false,
    domainRules: DomainRuleSet? = null,
    private val auxiliaryDnsTcp: ((DnsRouting.TcpQuery) -> Unit)? = null,
    private val fullProfileId: String? = null,
    private val packetClockNanos: () -> Long = System::nanoTime,
    private val exchangeEcho: ((DirectEcho) -> ByteArray?)? = null,
) : Closeable {
    init { require(queueCapacity > 0 && maxFlows > 0 && flowTtlMillis > 0) }

    private sealed interface Event {
        data class Out(val bytes: ByteArray, val receivedAtNanos: Long) : Event
        data class In(val id: String, val generation: Long, val datagram: ReceivedDatagram, val receivedAtNanos: Long) : Event
        data class DirectIn(val generation: Long, val bytes: ByteArray) : Event
        data class EchoIn(val bytes: ByteArray) : Event
    }
    private data class Active(val server: ServerTransport, val reader: Thread)
    private data class DirectActive(val stack: DirectPacketStack, val generation: Long)
    private data class AuxiliaryPort(val profileId: String, val generation: Long, var observed: Boolean = false)
    private data class Pin(val id: String?, val generation: Long, var seen: Long, val actualIp: IpAddress? = null)
    private data class ServerFlow(val id: String, val generation: Long, val wire: FlowKey)
    private sealed interface Target {
        data class Server(val value: ServerTransport) : Target
        data class Direct(val value: DirectActive) : Target
    }
    private val lock = Any()
    private val active = mutableMapOf<String, Active>()
    private val deadReaders = mutableSetOf<String>()
    private var direct: DirectActive? = null
    private val routePolicy = StaticRoutePolicy(uidProfiles.toMap(), rules)
    private val dnsRules = domainRules ?: DomainRuleSet(emptyList())
    private val dnsRouting = DnsRouting(clock, dnsRules, dnsProfileId)
    private val pins = LinkedHashMap<FlowKey, Pin>(16, .75f, true)
    private val wireToOriginal = HashMap<ServerFlow, FlowKey>()
    private val unknown = LinkedHashMap<FlowKey, Long>(16, .75f, true)
    private val auxiliaryPorts = HashMap<Int, AuxiliaryPort>()
    private val retiredAuxiliaryPorts = LinkedHashMap<Int, Long>()
    private val queue = ArrayBlockingQueue<Event>(queueCapacity)
    private val echoWorkers = ThreadPoolExecutor(0, 8, 10, TimeUnit.SECONDS, SynchronousQueue()) {
        task -> Thread(task, "miga-direct-echo")
    }
    private val running = AtomicBoolean(false)
    private val queueDrops = AtomicLong()
    private val decodedAt = LongArray(1)
    private val submittedAt = LongArray(1)
    private var tunReader: Thread? = null
    private var worker: Thread? = null
    private val stats = mutableMapOf<String, TunnelStats>()
    private var unknownOwner = 0L
    private var directCounts = DirectCounters()
    private val malformedOutgoing = AtomicLong()
    private val oversizedOutgoing = AtomicLong()
    val inputDrops get() = InputDrops(queueDrops.get(), malformedOutgoing.get(), oversizedOutgoing.get())
    val unknownOwnerDrops: Long get() = synchronized(lock) { unknownOwner }
    val directCounters: DirectCounters get() = synchronized(lock) { directCounts }
    val dnsCounters: DnsCounters get() = dnsRouting?.counters ?: DnsCounters()

    /** Register before the OS TCP stack emits SYN through this VPN. */
    fun registerAuxiliaryDnsPort(port: Int, profile: String, generation: Long): Boolean = synchronized(lock) {
        if (!running.get() || port !in 1..65535 || auxiliaryPorts.size >= 32 ||
            port in auxiliaryPorts || active[profile]?.server?.generation != generation) false
        else {
            removePins { key, _ -> key.protocol == 6 && key.sourcePort == port &&
                key.destinationPort == 53 && key.destinationIp == DNS_ADDRESS }
            retiredAuxiliaryPorts.remove(port)
            auxiliaryPorts[port] = AuxiliaryPort(profile, generation)
            true
        }
    }

    fun unregisterAuxiliaryDnsPort(port: Int, profile: String, generation: Long) = synchronized(lock) {
        if (auxiliaryPorts[port]?.let { it.profileId == profile && it.generation == generation } == true)
            auxiliaryPorts.remove(port).also { retireAuxiliaryPort(port) }
    }

    fun auxiliaryDnsPortObserved(port: Int, profile: String, generation: Long): Boolean =
        synchronized(lock) { auxiliaryPorts[port]?.let {
            it.profileId == profile && it.generation == generation && it.observed
        } == true }

    fun auxiliaryDnsAnswer(query: DnsRouting.TcpQuery, answer: ByteArray): Boolean =
        dnsRouting?.auxiliaryTcpAnswer(query.token, query.profileId, query.generation, answer) ?: false

    fun start() {
        check(running.compareAndSet(false, true))
        worker = Thread(::process, "miga-multi-worker").also { it.start() }
        tunReader = Thread(::readTun, "miga-tun-reader").also { it.start() }
    }

    fun attach(server: ServerTransport) {
        check(running.get())
        val reader = Thread({ readUdp(server) }, "miga-udp-${server.profileId.take(8)}")
        synchronized(lock) {
            check(server.profileId !in active)
            active[server.profileId] = Active(server, reader)
            stats[server.profileId] = TunnelStats()
            deadReaders.remove(server.profileId)
        }
        reader.start()
    }

    fun detach(id: String, generation: Long) {
        retireServer(id, generation)?.close()
    }

    fun retireServer(id: String, generation: Long): Closeable? {
        val old = synchronized(lock) {
            val current = active[id] ?: return null
            if (current.server.generation != generation) return null
            active.remove(id)
            deadReaders.remove(id)
            auxiliaryPorts.entries.removeIf {
                if (it.value.profileId == id && it.value.generation == generation) {
                    retireAuxiliaryPort(it.key); true
                } else false
            }
            removePins { _, pin -> pin.id == id && pin.generation == generation }
            dnsRouting?.detach(id, generation)
            current
        }
        return Closeable {
            val deadline = ShutdownDeadline()
            try { old.server.transport.close() }
            finally { deadline.await(old.reader) }
        }
    }

    fun attachDirect(stack: DirectPacketStack, generation: Long) {
        check(allowDirect && running.get())
        synchronized(lock) {
            check(direct == null)
            direct = DirectActive(stack, generation)
        }
    }

    fun detachDirect(generation: Long) {
        retireDirect(generation)?.close()
    }

    fun retireDirect(generation: Long): DirectPacketStack? = synchronized(lock) {
        val current = direct ?: return null
        if (current.generation != generation) return null
        direct = null
        removePins { _, pin -> pin.id == null }
        current.stack
    }

    fun offerDirectResponse(generation: Long, bytes: ByteArray) {
        if (!running.get()) return
        if (!queue.offer(Event.DirectIn(generation, bytes))) {
            queueDrops.incrementAndGet()
            synchronized(lock) { directCounts = directCounts.copy(queueDrops = directCounts.queueDrops + 1) }
        }
    }

    private fun readTun() {
        val receivedAt = LongArray(1)
        try {
            while (running.get()) {
                receivedAt[0] = Long.MIN_VALUE
                val bytes = device.read(receivedAt)
                if (bytes == null) { if (running.get()) onFatal(); break }
                val arrived = receivedAt[0].takeUnless { it == Long.MIN_VALUE } ?: packetClockNanos()
                if (!queue.offer(Event.Out(bytes, arrived))) queueDrops.incrementAndGet()
            }
        } catch (_: Exception) { if (running.get()) onFatal() }
    }

    private fun readUdp(server: ServerTransport) {
        var attempt = 0
        try {
            while (running.get()) {
                try {
                    val received = server.transport.receive()
                    if (received == null) {
                        signalFailure(server.profileId, server.generation)
                        break
                    }
                    attempt = 0
                    val arrived = received.receivedAtNanos ?: packetClockNanos()
                    if (!queue.offer(Event.In(server.profileId, server.generation, received, arrived))) queueDrops.incrementAndGet()
                } catch (_: Exception) {
                    if (++attempt > 3) {
                        synchronized(lock) {
                            if (active[server.profileId]?.server?.generation == server.generation) deadReaders.add(server.profileId)
                        }
                        signalFailure(server.profileId, server.generation)
                        break
                    }
                    try {
                        Thread.sleep(when (attempt) { 1 -> 100L; 2 -> 300L; else -> 600L })
                    } catch (_: InterruptedException) {
                        signalFailure(server.profileId, server.generation)
                        break
                    }
                }
            }
        } finally {
            synchronized(lock) {
                if (active[server.profileId]?.server?.generation == server.generation) deadReaders.add(server.profileId)
            }
        }
    }

    fun readerAlive(id: String, generation: Long): Boolean =
        synchronized(lock) { active[id]?.server?.generation == generation && id !in deadReaders }

    private fun signalFailure(id: String, generation: Long) {
        val current = synchronized(lock) { running.get() && active[id]?.server?.generation == generation }
        if (current) onFailure(id, generation)
    }

    private fun process() {
        while (running.get()) {
            val event = try { queue.take() } catch (_: InterruptedException) { break }
            if (!running.get()) break
            when (event) {
                is Event.Out -> outgoing(event)
                is Event.In -> incoming(event)
                is Event.DirectIn -> incomingDirect(event)
                is Event.EchoIn -> {
                    try { device.write(event.bytes) } catch (_: Exception) { onFatal(); return }
                    synchronized(lock) { directCounts = directCounts.copy(received = directCounts.received + 1) }
                }
            }
        }
    }

    private fun directOther(bytes: ByteArray) {
        if (bytes.size >= 20) {
            val version = Ipv4Packet.u8(bytes, 0) ushr 4
            val protocol = Ipv4Packet.u8(bytes, if (version == 6) 6 else 9)
            val unsupported = when (version) {
                4 -> protocol != 1 && Ipv4Packet.u16(bytes, 2) == bytes.size
                6 -> protocol != 58 && Ipv4Packet.u16(bytes, 4) == bytes.size - 40
                else -> false
            }
            if (unsupported && protocol != 6 && protocol != 17) {
                synchronized(lock) { directCounts = directCounts.copy(unavailable = directCounts.unavailable + 1) }
                return
            }
        }
        val echo = DirectEcho.parse(bytes)
        if (echo == null) { malformedOutgoing.incrementAndGet(); return }
        val exchange = exchangeEcho
        if (exchange == null) {
            synchronized(lock) { directCounts = directCounts.copy(unavailable = directCounts.unavailable + 1) }
            return
        }
        try {
            echoWorkers.execute {
                if (!running.get()) return@execute
                val response = try { exchange(echo) } catch (_: Exception) { null }
                if (!running.get()) return@execute
                if (response == null) {
                    synchronized(lock) { directCounts = directCounts.copy(unavailable = directCounts.unavailable + 1) }
                    return@execute
                }
                val reply = echo.restore(response)
                if (reply == null) rejectDirectReply()
                else if (!queue.offer(Event.EchoIn(reply))) queueDrops.incrementAndGet()
            }
            synchronized(lock) { directCounts = directCounts.copy(sent = directCounts.sent + 1) }
        } catch (_: RejectedExecutionException) {
            synchronized(lock) { directCounts = directCounts.copy(queueDrops = directCounts.queueDrops + 1) }
        }
    }

    private fun outgoing(event: Event.Out) {
        val bytes = event.bytes
        if (bytes.size > TunnelPacketLimits.MAX_INNER_PACKET) { oversizedOutgoing.incrementAndGet(); return }
        val packet = Ipv4Packet.parseOwned(bytes) ?: return directOther(bytes)
        val key = FlowKey.from(packet)
        val now = clock.elapsedMillis()
        if (fullProfileId != null && !PublicRoutes.isPublic(key.destination)) return
        if (fullProfileId == null && packet.protocol == 17 && key.destinationPort == 53 &&
            key.destinationIp == DNS_ADDRESS) {
            val message = DnsParser.parse(packet.bytes.copyOfRange(packet.headerLength + 8, packet.bytes.size))
            if (message == null || message.response || message.truncated) return
            val uid = try { owner.ownerUid(key) } catch (_: Exception) { -1 }
            if (uid < 0 || uid in uidProfiles && uidProfiles[uid] == null) return
            val selected = uidProfiles[uid] ?: dnsRules.profileFor(message.question.name)
            if (selected == null) {
                val target = choose(key, now)
                if (target is Target.Direct) {
                    val accepted = try { target.value.stack.send(bytes) } catch (_: Exception) { false }
                    synchronized(lock) { directCounts = directCounts.copy(
                        sent = directCounts.sent + if (accepted) 1 else 0,
                        queueDrops = directCounts.queueDrops + if (accepted) 0 else 1) }
                }
                return
            }
            val servers = synchronized(lock) { active.mapValues { it.value.server.generation } }
            val sends = dnsRouting.query(packet, servers, selected) ?: emptyList()
            for (send in sends) {
                val server = synchronized(lock) { active[send.profileId]?.server?.takeIf { it.generation == send.generation } }
                    ?: continue
                try {
                    val port = server.codec.port
                    val encoded = server.codec.encode(send.packet, port)
                    if (encoded == null) { update(server.profileId, server.generation) { it.copy(encodeDrops = it.encodeDrops + 1) }; continue }
                    val delay = submitToTunnel(server, encoded, port, event.receivedAtNanos)
                    update(server.profileId, server.generation) { it.copy(sent = it.sent + 1,
                        outboundDelay = it.outboundDelay.record(delay),
                        unansweredSinceMillis = if (it.unansweredSinceMillis == 0L) now else it.unansweredSinceMillis) }
                } catch (_: Exception) { signalFailure(server.profileId, server.generation) }
            }
            return
        }
        val target = choose(key, now) ?: return
        if (target is Target.Direct) {
            val accepted = try { target.value.stack.send(bytes) } catch (_: Exception) { false }
            synchronized(lock) {
                if (direct?.generation == target.value.generation) directCounts = directCounts.copy(
                    sent = directCounts.sent + if (accepted) 1 else 0,
                    queueDrops = directCounts.queueDrops + if (accepted) 0 else 1)
            }
            return
        }
        val server = (target as Target.Server).value
        val maxMss = (TunnelPacketLimits.MAX_INNER_PACKET - packet.headerLength - packet.transportHeaderLength)
            .coerceAtMost(TunnelPacketLimits.TUNNEL_MAX_MSS)
        if (maxMss < 1) return
        val clamped = packet.clampMssForSend(maxMss) ?: return
        val actualIp = synchronized(lock) { pins[key]?.actualIp }
        val payload = if (actualIp != null && actualIp != key.destination)
            PacketRewrite.address(packet.copy(bytes = clamped), actualIp, true) else clamped
        if (fullProfileId == null && packet.protocol == 6 && key.destinationPort == 53 && key.destinationIp == DNS_ADDRESS) {
            val generations = synchronized(lock) { active.mapValues { it.value.server.generation } }
            val observation = dnsRouting.observeTcpChecked(packet, true, server.generation,
                generations, server.profileId, applicationRule = true)
            if (observation?.accepted == false) return
            observation?.queries?.forEach {
                runCatching { auxiliaryDnsTcp?.invoke(it) }
            }
        }
        try {
            val port = server.codec.port
            val encoded = server.codec.encode(payload, port)
            if (encoded == null) {
                if (port == 0 && packet.protocol == 6 && deferTcp(server, payload, event, TcpWait.PATH_CHANGE)) return
                update(server.profileId, server.generation) { it.copy(encodeDrops = it.encodeDrops + 1) }
                return
            }
            val delay = try {
                submitToTunnel(server, encoded, port, event.receivedAtNanos)
            } catch (error: IOException) {
                if (packet.protocol == 6) deferTcp(server, payload, event, TcpWait.SEND_FAILURE)
                throw error
            }
            if (packet.protocol == 6 && packet.bytes[packet.headerLength + 13].toInt() and 2 != 0 &&
                key.destinationPort == 53 && key.destinationIp == DNS_ADDRESS &&
                key.sourceIp == VPN_ADDRESS) synchronized(lock) {
                auxiliaryPorts[key.sourcePort]?.takeIf {
                    it.profileId == server.profileId && it.generation == server.generation
                }?.observed = true
            }
            recordSend(server, delay, now)
        } catch (_: Exception) { signalFailure(server.profileId, server.generation) }
    }

    private fun deferTcp(server: ServerTransport, payload: ByteArray, event: Event.Out, reason: TcpWait): Boolean =
        server.transport.deferTcp(payload, DeferredTcp(event.receivedAtNanos, reason) { delay ->
            if (delay != null) recordSend(server, delay, clock.elapsedMillis(), reason)
            else update(server.profileId, server.generation) { it.copy(deferredTcpDrops = it.deferredTcpDrops + 1) }
        })

    private fun recordSend(server: ServerTransport, delay: Long, now: Long, reason: TcpWait? = null) {
        update(server.profileId, server.generation) {
            it.copy(sent = it.sent + 1, outboundDelay = it.outboundDelay.record(delay),
                unansweredSinceMillis = if (it.unansweredSinceMillis == 0L) now else it.unansweredSinceMillis,
                recoveredTcp = it.recoveredTcp + if (reason != null) 1 else 0,
                pathWaitOver100 = it.pathWaitOver100 + if (reason == TcpWait.PATH_CHANGE && delay > 100_000_000L) 1 else 0,
                retryOver100 = it.retryOver100 + if (reason == TcpWait.SEND_FAILURE && delay > 100_000_000L) 1 else 0)
        }
    }

    private fun submitToTunnel(server: ServerTransport, packet: ByteArray, port: Int, receivedAtNanos: Long): Long {
        submittedAt[0] = packetClockNanos()
        server.transport.send(packet, port, submittedAt)
        return submittedAt[0] - receivedAtNanos
    }

    private fun submitToTun(packet: ByteArray): Long {
        submittedAt[0] = packetClockNanos()
        device.write(packet, submittedAt)
        return submittedAt[0] - decodedAt[0]
    }

    private fun choose(key: FlowKey, now: Long): Target? {
        synchronized(lock) {
            livePin(key, now)?.let {
                it.seen = now
                return targetFor(it)
            }
            pruneExpiredPins(now)
        }
        if (key.protocol == 6 && key.sourceIp == VPN_ADDRESS && key.destinationIp == DNS_ADDRESS &&
            key.destinationPort == 53 && synchronized(lock) {
                retiredAuxiliaryPorts[key.sourcePort]?.let { now < it } == true
            }) return null
        if (synchronized(lock) { unknown[key]?.let { now >= it && now - it < 5_000 } == true }) return null
        var mappedIp: IpAddress? = null
        val auxiliary = if (key.protocol == 6 && key.destinationPort == 53 &&
            key.destinationIp == DNS_ADDRESS && key.sourceIp == VPN_ADDRESS)
            synchronized(lock) { auxiliaryPorts[key.sourcePort] } else null
        val decision = if (fullProfileId != null) RouteDecision.Server(fullProfileId)
            else if (auxiliary != null) RouteDecision.Server(auxiliary.profileId)
            else if (key.destinationPort == 53 && key.destinationIp == DNS_ADDRESS) {
                val uid = try { owner.ownerUid(key) } catch (_: Exception) { -1 }
                when {
                    uid < 0 -> RouteDecision.UnknownOwner
                    uid in uidProfiles -> uidProfiles[uid]?.let(RouteDecision::Server)
                        ?: RouteDecision.AmbiguousOwner
                    // The domain is unknown at TCP SYN. Without an application assignment,
                    // a domain rule cannot safely select this connection's server.
                    key.protocol == 6 && dnsRules.isNotEmpty() -> RouteDecision.AmbiguousDns
                    else -> RouteDecision.Direct
                }
            } else {
            val uid = try { owner.ownerUid(key) } catch (_: Exception) { -1 }
            val basic = routePolicy.decide(uid, key.destination)
            val lookup = when (basic) {
                is RouteDecision.Server -> if (uid in uidProfiles) dnsRouting?.lookup(key.destination, basic.profileId,
                    synchronized(lock) { active.mapValues { it.value.server.generation } }) else null
                RouteDecision.Direct -> dnsRouting?.lookup(key.destination, null,
                    synchronized(lock) { active.mapValues { it.value.server.generation } })
                else -> null
            }
            when (lookup) {
                is DnsRouting.Lookup.Match -> { mappedIp = lookup.actualIp
                    if (basic == RouteDecision.Direct) RouteDecision.Server(lookup.profileId) else basic }
                DnsRouting.Lookup.Ambiguous -> if (basic is RouteDecision.Server) basic
                    else RouteDecision.AmbiguousDns
                else -> basic
            }
        }
        return synchronized(lock) {
            livePin(key, now)?.let { return@synchronized targetFor(it) }
            val target = when (decision) {
                is RouteDecision.Server -> active[decision.profileId]?.server?.takeIf {
                    auxiliary == null || it.generation == auxiliary.generation
                }?.let(Target::Server).also {
                    if (it == null) directCounts = directCounts.copy(serverUnavailable = directCounts.serverUnavailable + 1)
                }
                RouteDecision.Direct -> if (allowDirect) direct?.let(Target::Direct).also {
                    if (it == null) directCounts = directCounts.copy(unavailable = directCounts.unavailable + 1)
                } else {
                    unknownOwner++
                    unknown[key] = now
                    if (unknown.size > 1024) unknown.remove(unknown.keys.first())
                    null
                }
                RouteDecision.UnknownOwner, RouteDecision.AmbiguousOwner, RouteDecision.AmbiguousDns -> {
                    unknownOwner++
                    if (decision == RouteDecision.AmbiguousOwner)
                        directCounts = directCounts.copy(ambiguousOwner = directCounts.ambiguousOwner + 1)
                    unknown[key] = now
                    if (unknown.size > 1024) unknown.remove(unknown.keys.first())
                    null
                }
            }
            if (target != null) {
                val pin = when (target) {
                    is Target.Server -> Pin(target.value.profileId, target.value.generation, now, mappedIp)
                    is Target.Direct -> Pin(null, target.value.generation, now)
                }
                val wire = serverFlow(key, pin)
                if (wire != null) {
                    val previous = wireToOriginal[wire]
                    if (previous != null && previous != key && livePin(previous, now) != null)
                        return@synchronized null
                    wireToOriginal[wire] = key
                }
                pins[key] = pin
                if (pins.size > maxFlows) removePin(pins.keys.first())
            }
            target
        }
    }

    private fun targetFor(pin: Pin): Target? = if (pin.id == null)
        direct?.takeIf { it.generation == pin.generation }?.let(Target::Direct)
    else active[pin.id]?.server?.takeIf { it.generation == pin.generation }?.let(Target::Server)

    private fun incomingDirect(event: Event.DirectIn) {
        if (event.bytes.isEmpty() || event.bytes.size > TunnelPacketLimits.MAX_INNER_PACKET) {
            rejectDirectReply(); return
        }
        val packet = Ipv4Packet.parse(event.bytes) ?: run { rejectDirectReply(); return }
        val key = FlowKey.from(packet).reverse()
        val now = clock.elapsedMillis()
        val owned = synchronized(lock) {
            val pin = livePin(key, now)
            if (direct?.generation != event.generation || pin == null || pin.id != null ||
                pin.generation != event.generation) false
            else { pin.seen = now; true }
        }
        if (!owned) { rejectDirectReply(); return }
        try { device.write(event.bytes) }
        catch (_: Exception) { onFatal(); return }
        synchronized(lock) {
            if (direct?.generation == event.generation)
                directCounts = directCounts.copy(received = directCounts.received + 1)
        }
    }

    private fun rejectDirectReply() = synchronized(lock) {
        directCounts = directCounts.copy(rejectedReplies = directCounts.rejectedReplies + 1)
    }

    private fun incoming(event: Event.In) {
        val server = synchronized(lock) { active[event.id]?.server?.takeIf { it.generation == event.generation } } ?: return
        val datagram = event.datagram
        if (datagram.sourceIp != server.serverIp || datagram.sourcePort != server.codec.port) {
            update(event.id, event.generation) { it.copy(unknownEndpoint = it.unknownEndpoint + 1) }; return
        }
        if (datagram.bytes.isEmpty() || datagram.bytes.size > 65507) {
            update(event.id, event.generation) { it.copy(oversized = it.oversized + 1) }; return
        }
        decodedAt[0] = event.receivedAtNanos
        val decoded = server.codec.decode(datagram.bytes, datagram.sourcePort, decodedAt) ?: return
        val packet = Ipv4Packet.parse(decoded)
        if (packet == null) { update(event.id, event.generation) { it.copy(malformed = it.malformed + 1) }; return }
        if (fullProfileId == null && packet.protocol == 17 && packet.sourcePort == 53 &&
            FlowKey.from(packet).sourceIp == DNS_ADDRESS) {
            val answer = dnsRouting.answer(packet, event.id, event.generation)
            if (answer != null) {
                answer.packet?.let {
                    val delay = try { submitToTun(it) } catch (_: Exception) { onFatal(); return }
                    update(event.id, event.generation) { stat -> stat.copy(received = stat.received + 1,
                        inboundDelay = stat.inboundDelay.record(delay),
                        lastReplyMillis = clock.elapsedMillis(), unansweredSinceMillis = 0) }
                }
                return
            }
        }
        val wireKey = FlowKey.from(packet).reverse()
        val flow = ServerFlow(event.id, event.generation, wireKey)
        val now = clock.elapsedMillis()
        val key = synchronized(lock) {
            wireToOriginal[flow]?.takeIf { livePin(it, now) != null }
        }
        if (key == null) { update(event.id, event.generation) { it.copy(unknownFlow = it.unknownFlow + 1) }; return }
        val maxMss = (TunnelPacketLimits.MAX_INNER_PACKET - packet.headerLength - packet.transportHeaderLength)
            .coerceAtMost(TunnelPacketLimits.TUNNEL_MAX_MSS)
        val clamped = if (maxMss > 0) packet.clampMssForSend(maxMss) else null
        val payload = if (clamped != null && key != wireKey)
            PacketRewrite.address(packet.copy(bytes = clamped), key.destination, false) else clamped
        if (payload == null) { update(event.id, event.generation) { it.copy(malformed = it.malformed + 1) }; return }
        val stillOwned = synchronized(lock) {
            val pin = livePin(key, now)
            if (active[event.id]?.server?.generation != event.generation || pin == null ||
                wireToOriginal[flow] != key) false
            else { pin.seen = now; true }
        }
        if (!stillOwned) return
        if (fullProfileId == null && packet.protocol == 6 && key.destinationPort == 53 && key.destinationIp == DNS_ADDRESS) {
            if (!dnsRouting.observeTcpChecked(packet, false, event.generation,
                primary = event.id).accepted) return
        }
        val delay = try { submitToTun(payload) }
        catch (_: Exception) { onFatal(); return }
        update(event.id, event.generation) { it.copy(received = it.received + 1,
            inboundDelay = it.inboundDelay.record(delay), lastReplyMillis = now, unansweredSinceMillis = 0) }
    }

    private fun update(id: String, generation: Long, change: (TunnelStats) -> TunnelStats) {
        val next = synchronized(lock) {
            if (active[id]?.server?.generation != generation) return@synchronized null
            val updated = change(stats[id] ?: TunnelStats())
            stats[id] = updated
            updated
        } ?: return
        onStats(id, generation, next)
    }

    private fun serverFlow(key: FlowKey, pin: Pin): ServerFlow? = pin.id?.let {
        val address = pin.actualIp
        val wire = if (address != null && address != key.destination) key.copy(destination = address) else key
        ServerFlow(it, pin.generation, wire)
    }

    private fun removePin(key: FlowKey) {
        val pin = pins.remove(key) ?: return
        serverFlow(key, pin)?.let { wireToOriginal.remove(it) }
    }

    private fun removePins(predicate: (FlowKey, Pin) -> Boolean) {
        val iterator = pins.entries.iterator()
        while (iterator.hasNext()) {
            val (key, pin) = iterator.next()
            if (predicate(key, pin)) {
                serverFlow(key, pin)?.let { wireToOriginal.remove(it) }
                iterator.remove()
            }
        }
    }

    private fun expired(pin: Pin, now: Long): Boolean =
        now < pin.seen || now - pin.seen >= flowTtlMillis

    private fun livePin(key: FlowKey, now: Long): Pin? {
        val pin = pins[key] ?: return null
        if (!expired(pin, now)) return pin
        removePin(key)
        return null
    }

    private fun pruneExpiredPins(now: Long) {
        val iterator = pins.entries.iterator()
        repeat(8) {
            if (!iterator.hasNext()) return
            val (key, pin) = iterator.next()
            if (!expired(pin, now)) return
            serverFlow(key, pin)?.let { wireToOriginal.remove(it) }
            iterator.remove()
        }
    }

    private fun retireAuxiliaryPort(port: Int) {
        retiredAuxiliaryPorts[port] = clock.elapsedMillis() + 30_000
        if (retiredAuxiliaryPorts.size > 128) retiredAuxiliaryPorts.remove(retiredAuxiliaryPorts.keys.first())
    }

    override fun close() = close(ShutdownDeadline())

    fun close(deadline: ShutdownDeadline) {
        if (!running.compareAndSet(true, false)) return
        val (old, oldDirect) = synchronized(lock) {
            val servers = active.values.toList()
            val stack = direct
            active.clear(); direct = null; pins.clear(); wireToOriginal.clear(); unknown.clear()
            auxiliaryPorts.clear(); retiredAuxiliaryPorts.clear()
            dnsRouting?.clear()
            servers to stack
        }
        echoWorkers.shutdownNow()
        val errors = mutableListOf<Throwable>()
        old.forEach { runCatching { it.server.transport.close() }.onFailure(errors::add) }
        runCatching { device.close() }.onFailure(errors::add)
        worker?.interrupt()
        runCatching { oldDirect?.stack?.close(deadline) }.onFailure(errors::add)
        runCatching { check(echoWorkers.awaitTermination(deadline.remainingNanos(), TimeUnit.NANOSECONDS)) }.onFailure(errors::add)
        (old.map { it.reader } + listOfNotNull(tunReader, worker)).forEach {
            if (it !== Thread.currentThread()) runCatching {
                deadline.await(it)
            }.onFailure(errors::add)
        }
        queue.clear()
        if (errors.isNotEmpty()) throw IOException("Multi-server tunnel cleanup failed").also { failure ->
            errors.forEach(failure::addSuppressed)
        }
    }

    companion object { private const val DNS_ADDRESS = 0x01010101; private const val VPN_ADDRESS = 0x0afe5302 }
}
