package org.miga.core

import java.math.BigInteger
import java.net.Inet6Address
import java.net.InetAddress

data class Ipv4Interval(val first: BigInteger, val last: BigInteger) {
    constructor(first: Long, last: Long) : this(first.toBigInteger(), last.toBigInteger())
    init { require(first.signum() >= 0 && first <= last && last.bitLength() <= 128) }

    fun contains(ip: Int): Boolean = (ip.toLong() and MAX).toBigInteger() in first..last
    fun contains(ip: BigInteger): Boolean = ip in first..last
    fun overlaps(other: Ipv4Interval): Boolean = first <= other.last && other.first <= last

    companion object {
        private const val MAX = 0xffff_ffffL

        fun address(text: String): Long {
            val parts = text.trim().split('.')
            require(parts.size == 4 && parts.all { part ->
                part.isNotEmpty() && part.length <= 3 && part.all { it in '0'..'9' } &&
                    part.toIntOrNull() in 0..255
            }) { "Enter a valid IPv4 address" }
            return parts.fold(0L) { value, part -> (value shl 8) or part.toLong() }
        }

        private fun parse6(text: String): Ipv4Interval {
            fun numeric(value: String): BigInteger {
                val raw = value.trim()
                require(':' in raw && raw.all { it in "0123456789abcdefABCDEF:." })
                val ip = runCatching { InetAddress.getByName(raw) }.getOrNull()
                require(ip is Inet6Address)
                return BigInteger(1, ip.address)
            }
            val parts = text.split('-', '/')
            require(parts.size in 1..2)
            val ip = numeric(parts.first())
            val result = when {
                '-' in text -> Ipv4Interval(ip, numeric(parts.last()))
                '/' in text -> {
                    val prefix = parts.last().toIntOrNull()
                    require(prefix != null && prefix in 0..128 && parts.last().all { it in '0'..'9' })
                    val bits = 128 - prefix
                    val first = ip.shiftRight(bits).shiftLeft(bits)
                    Ipv4Interval(first, first + BigInteger.ONE.shiftLeft(bits) - BigInteger.ONE)
                }
                else -> Ipv4Interval(ip, ip)
            }
            require(result.first.shiftRight(125) == BigInteger.ONE && result.last.shiftRight(125) == BigInteger.ONE)
            return result
        }

        fun parse(text: String): Ipv4Interval {
            if (':' in text) return parse6(text.trim())
            val value = text.trim()
            val range = value.split('-')
            val interval = when {
                range.size == 2 -> Ipv4Interval(address(range[0]), address(range[1]))
                range.size != 1 -> throw IllegalArgumentException("Enter an IPv4 address, CIDR, or range")
                '/' in value -> {
                    val cidr = value.split('/')
                    require(cidr.size == 2 && cidr[1].all { it in '0'..'9' }) { "Invalid CIDR" }
                    val prefix = cidr[1].toIntOrNull()
                    require(prefix != null && prefix in 0..32) { "Invalid CIDR prefix" }
                    val mask = if (prefix == 0) 0L else (MAX shl (32 - prefix)) and MAX
                    val first = address(cidr[0]) and mask
                    Ipv4Interval(first, first or (MAX xor mask))
                }
                else -> address(value).let { Ipv4Interval(it, it) }
            }
            require(PublicRoutes.excluded.none { excluded ->
                val mask = if (excluded.prefix == 0) 0L else (MAX shl (32 - excluded.prefix)) and MAX
                val first = (excluded.address.toLong() and MAX) and mask
                interval.overlaps(Ipv4Interval(first, first or (MAX xor mask)))
            }) { "Rule includes an excluded IPv4 destination" }
            return interval
        }

        fun canonical(interval: Ipv4Interval): String =
            if (interval.first == interval.last) dotted(interval.first)
            else "${dotted(interval.first)}-${dotted(interval.last)}"

        fun normalize(text: String): String {
            val interval = parse(text)
            val value = text.trim()
            if ('/' !in value) return canonical(interval)
            val prefix = value.substringAfter('/').toInt()
            return "${dotted(interval.first)}/$prefix"
        }

        private fun dotted(value: BigInteger): String =
            if (value.bitLength() > 32) InetAddress.getByAddress(value.toByteArray()).hostAddress!!
            else (24 downTo 0 step 8).joinToString(".") { ((value.toLong() ushr it) and 255).toString() }
    }
}

data class StaticIpv4Rule(val id: String, val profileId: String, val interval: Ipv4Interval)

class StaticIpv4RuleSet(rules: List<StaticIpv4Rule>) {
    private val rows = ArrayList<StaticIpv4Rule>()

    init {
        require(rules.map { it.id }.toSet().size == rules.size) { "Duplicate rule ID" }
        for (next in rules.sortedBy { it.interval.first }) {
            val last = rows.lastOrNull()
            if (last != null && last.interval.last >= next.interval.first) {
                require(last.profileId == next.profileId) { "IP rules for different profiles overlap" }
            }
            if (last != null && last.profileId == next.profileId &&
                next.interval.first <= last.interval.last + BigInteger.ONE) {
                rows[rows.lastIndex] = last.copy(interval = Ipv4Interval(last.interval.first,
                    maxOf(last.interval.last, next.interval.last)))
            } else rows.add(next)
        }
    }

    private fun find(value: BigInteger): String? {
        val index = rows.binarySearch {
            when {
                it.interval.last < value -> -1
                it.interval.first > value -> 1
                else -> 0
            }
        }
        return rows.getOrNull(index)?.profileId
    }

    fun profileFor(ip: IpAddress): String? {
        val address = ip.ipv6 ?: return profileFor(ip.ipv4)
        if (!PublicRoutes.isPublic(ip)) return null
        return find(BigInteger(1, address.address))
    }

    fun profileFor(ip: Int): String? = find((ip.toLong() and 0xffffffffL).toBigInteger())
}

sealed interface RouteDecision {
    data class Server(val profileId: String) : RouteDecision
    data object Direct : RouteDecision
    data object UnknownOwner : RouteDecision
    data object AmbiguousOwner : RouteDecision
    data object AmbiguousDns : RouteDecision
}

/** DNS is selected separately before this ordinary-flow policy is called. */
class StaticRoutePolicy(private val uidProfiles: Map<Int, String?>, private val rules: StaticIpv4RuleSet) {
    fun decide(uid: Int, destinationIp: Int): RouteDecision = decide(uid, IpAddress(destinationIp))

    fun decide(uid: Int, destinationIp: IpAddress): RouteDecision {
        if (uid < 0) return RouteDecision.UnknownOwner
        if (uid in uidProfiles) {
            return uidProfiles[uid]?.let(RouteDecision::Server) ?: RouteDecision.AmbiguousOwner
        }
        return rules.profileFor(destinationIp)?.let(RouteDecision::Server) ?: RouteDecision.Direct
    }
}
