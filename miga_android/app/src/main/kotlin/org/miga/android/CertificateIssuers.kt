package org.miga.android

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

internal object CertificateIssuers {
    private const val MaxBytes = 128 * 1024
    private const val MaxHeader = 8192
    private val caIssuers = byteArrayOf(43, 6, 1, 5, 5, 7, 48, 2)

    class Cache(base: File, leaf: X509Certificate) {
        private val directory = File(base, "catalog-issuers")
        private val name = MessageDigest.getInstance("SHA-256").digest(leaf.issuerX500Principal.encoded)
            .joinToString("") { "%02x".format(it) }
        private val file = File(directory, "$name.der")

        fun read(): List<X509Certificate> = runCatching {
            if (file.length() !in 1L..MaxBytes.toLong()) return emptyList()
            decode(file.readBytes())
        }.getOrDefault(emptyList())

        fun save(chain: List<X509Certificate>) {
            runCatching {
                val bytes = ByteArrayOutputStream()
                for (issuer in chain) {
                    val der = issuer.encoded
                    if (bytes.size() + der.size > MaxBytes) return
                    bytes.write(der)
                }
                directory.mkdirs()
                val temp = File.createTempFile("issuers", ".tmp", directory)
                try {
                    temp.writeBytes(bytes.toByteArray())
                    Files.move(temp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING)
                } finally {
                    temp.delete()
                }
                directory.listFiles()?.filter { it.extension == "der" }
                    ?.sortedByDescending { it.lastModified() }?.drop(16)?.forEach { it.delete() }
            }
        }
    }

    private class Der(private val data: ByteArray) {
        private var index = 0
        fun matches(tag: Int) = remaining() && (data[index].toInt() and 255) == tag
        private fun next() = data[index++].toInt() and 255
        fun remaining() = index < data.size
        fun read(tag: Int): ByteArray {
            require(next() == tag)
            val first = next()
            val size = when (first) {
                in 0..127 -> first
                129 -> next()
                130 -> next() * 256 + next()
                else -> throw IllegalArgumentException()
            }
            require(size <= data.size - index)
            return data.copyOfRange(index, index + size).also { index += size }
        }
    }

    fun locations(certificate: X509Certificate): List<URI> {
        val extension = certificate.getExtensionValue("1.3.6.1.5.5.7.1.1") ?: return emptyList()
        return runCatching {
            val octets = Der(extension).read(0x04)
            val sequence = Der(Der(octets).read(0x30))
            buildList {
                while (sequence.remaining() && size < 3) {
                    val entry = Der(sequence.read(0x30))
                    if (!entry.read(0x06).contentEquals(caIssuers) || !entry.matches(0x86)) continue
                    val uri = runCatching { URI(entry.read(0x86).toString(Charsets.US_ASCII)) }.getOrNull()
                    if (uri != null && allowed(uri)) add(uri)
                }
            }
        }.getOrDefault(emptyList())
    }

    fun allowed(uri: URI): Boolean {
        val host = uri.host ?: return false
        return uri.toASCIIString().length <= 1024 && uri.rawUserInfo == null && uri.rawFragment == null &&
            host.contains('.') && host.last().isLetter() && !host.endsWith(".local", true) &&
            (uri.scheme == "http" && uri.port in listOf(-1, 80) || uri.scheme == "https" && uri.port in listOf(-1, 443))
    }

    fun publicAddress(address: InetAddress): Boolean {
        if (address !is Inet4Address || address.isAnyLocalAddress || address.isLoopbackAddress ||
            address.isSiteLocalAddress || address.isLinkLocalAddress || address.isMulticastAddress) return false
        val (a, b, c) = address.address.map { it.toInt() and 255 }
        return a in 1..223 && !(a == 100 && b in 64..127) &&
            !(a == 192 && (b == 0 && c in listOf(0, 2) || b == 88 && c == 99)) &&
            !(a == 198 && (b in 18..19 || b == 51 && c == 100)) && !(a == 203 && b == 0 && c == 113)
    }

    fun fetch(uri: URI, remaining: () -> Int): List<X509Certificate> {
        require(allowed(uri))
        val address = InetAddress.getAllByName(uri.host).firstOrNull(::publicAddress) ?: return emptyList()
        val secure = uri.scheme == "https"
        val data = Socket(java.net.Proxy.NO_PROXY).use { tcp ->
            tcp.connect(InetSocketAddress(address, if (secure) 443 else 80), remaining())
            tcp.soTimeout = remaining()
            val socket = if (secure) {
                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                (factory.createSocket(tcp, uri.host, 443, true) as SSLSocket).apply {
                    sslParameters = sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                    startHandshake()
                }
            } else tcp
            socket.use {
                val target = uri.rawPath.ifEmpty { "/" } + (uri.rawQuery?.let { q -> "?$q" } ?: "")
                val request = "GET $target HTTP/1.0\r\nHost: ${uri.host}\r\nConnection: close\r\n\r\n"
                it.getOutputStream().write(request.toByteArray(Charsets.US_ASCII))
                val input = it.getInputStream().buffered()
                val header = ByteArrayOutputStream()
                var last = 0
                while (last != 0x0d0a0d0a) {
                    require(header.size() < MaxHeader)
                    it.soTimeout = remaining()
                    val ch = input.read()
                    require(ch >= 0)
                    header.write(ch)
                    last = (last shl 8) or ch
                }
                val lines = header.toString("US-ASCII").split("\r\n")
                require(lines.first().split(' ').getOrNull(1) == "200")
                require(lines.none { line -> line.startsWith("Transfer-Encoding:", true) })
                val length = lines.firstOrNull { line -> line.startsWith("Content-Length:", true) }
                    ?.substringAfter(':')?.trim()?.toInt()
                require(length == null || length in 1..MaxBytes)
                val body = ByteArrayOutputStream()
                val buffer = ByteArray(4096)
                while (length == null || body.size() < length) {
                    it.soTimeout = remaining()
                    val count = input.read(buffer)
                    if (count < 0) break
                    require(body.size() + count <= MaxBytes)
                    body.write(buffer, 0, count)
                }
                require(length == null || body.size() == length)
                body.toByteArray()
            }
        }
        return decode(data)
    }

    private fun decode(data: ByteArray) = CertificateFactory.getInstance("X.509")
        .generateCertificates(ByteArrayInputStream(data)).filterIsInstance<X509Certificate>().take(8)
}
