package org.miga.android

import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.URI
import java.net.URL
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedTrustManager

internal object CatalogTls {
    private const val TimeoutMs = 10_000
    private const val WarmupNs = 15 * 60 * 1_000_000_000L
    private val prepared = LinkedHashMap<Pair<String, Int>, Long>()
    private var shared: SSLSocketFactory? = null

    @Synchronized
    fun factory(cacheDir: File): SSLSocketFactory {
        shared?.let { return it }
        val managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(null as KeyStore?)
        }.trustManagers
        val system = managers.filterIsInstance<X509ExtendedTrustManager>().firstOrNull()
            ?: return SSLSocketFactory.getDefault() as SSLSocketFactory
        return SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(CompletingManager(system, cacheDir)), null)
        }.socketFactory.also { shared = it }
    }

    fun invalidate(url: URL) {
        synchronized(prepared) { prepared.remove(url.host to url.port) }
    }

    fun prepare(url: URL, cacheDir: File) {
        require(url.protocol == "https" && url.userInfo == null)
        val key = url.host to url.port
        synchronized(prepared) {
            val previous = prepared[key]
            if (previous != null && System.nanoTime() - previous < WarmupNs) return
        }
        val port = if (url.port < 0) 443 else url.port
        Socket().use { tcp ->
            tcp.connect(InetSocketAddress(url.host, port), 5000)
            tcp.soTimeout = TimeoutMs
            (factory(cacheDir).createSocket(tcp, url.host, port, true) as SSLSocket).use { socket ->
                socket.sslParameters = socket.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                socket.startHandshake()
            }
        }
        synchronized(prepared) {
            prepared[key] = System.nanoTime()
            if (prepared.size > 16) prepared.remove(prepared.keys.first())
        }
    }

    private class CompletingManager(private val system: X509ExtendedTrustManager, private val cacheDir: File) : X509ExtendedTrustManager() {
        override fun getAcceptedIssuers() = system.acceptedIssuers

        override fun checkServerTrusted(chain: Array<X509Certificate>, type: String, socket: Socket) {
            val deadline = System.nanoTime() + TimeoutMs * 1_000_000L
            complete(chain, { certificates -> system.checkServerTrusted(certificates, type, socket) }, cacheDir) { uri ->
                CertificateIssuers.fetch(uri) {
                    val remaining = (deadline - System.nanoTime()) / 1_000_000
                    if (remaining <= 0) throw SocketTimeoutException()
                    minOf(remaining.toInt(), 4000)
                }
            }
        }

        override fun checkServerTrusted(chain: Array<X509Certificate>, type: String) =
            system.checkServerTrusted(chain, type)
        override fun checkServerTrusted(chain: Array<X509Certificate>, type: String, engine: SSLEngine) =
            system.checkServerTrusted(chain, type, engine)
        override fun checkClientTrusted(chain: Array<X509Certificate>, type: String, socket: Socket) =
            system.checkClientTrusted(chain, type, socket)
        override fun checkClientTrusted(chain: Array<X509Certificate>, type: String, engine: SSLEngine) =
            system.checkClientTrusted(chain, type, engine)
        override fun checkClientTrusted(chain: Array<X509Certificate>, type: String) =
            system.checkClientTrusted(chain, type)
    }

    internal fun complete(
        chain: Array<X509Certificate>,
        verify: (Array<X509Certificate>) -> Unit,
        cacheDir: File? = null,
        fetch: (URI) -> List<X509Certificate>
    ) {
        val original = try {
            verify(chain)
            return
        } catch (e: CertificateException) { e }
        if (chain.isEmpty() || chain.size > 10) throw original
        chain.first().checkValidity()
        val visited = mutableSetOf<URI>()
        val candidates = chain.drop(1).toMutableList()
        val cache = cacheDir?.let { CertificateIssuers.Cache(it, chain.first()) }
        val cached = cache?.read().orEmpty()
        candidates.addAll(cached)
        val expanded = mutableSetOf<X509Certificate>()

        var attempts = 0
        fun loadIssuer(uri: URI): List<X509Certificate> {
            repeat(2) {
                if (attempts >= 4) return emptyList()
                attempts++
                try {
                    return fetch(uri)
                } catch (failure: Exception) {
                    if (failure !is SocketTimeoutException && failure !is SocketException) return emptyList()
                }
            }
            return emptyList()
        }

        fun extend(path: List<X509Certificate>): Boolean {
            val tail = path.last()
            if (tail.subjectX500Principal == tail.issuerX500Principal || path.size >= 8 || !expanded.add(tail)) return false
            fun tryIssuer(issuer: X509Certificate): Boolean {
                if (issuer.basicConstraints < 0 || issuer.subjectX500Principal != tail.issuerX500Principal ||
                    issuer in path || issuer.keyUsage?.let { it.getOrNull(5) != true } == true) return false
                try {
                    issuer.checkValidity()
                    tail.verify(issuer.publicKey)
                } catch (_: java.security.GeneralSecurityException) { return false }
                val extended = path + issuer
                try {
                    verify(extended.toTypedArray())
                    val intermediates = extended.drop(1)
                    if (intermediates != cached) cache?.save(intermediates)
                    return true
                } catch (_: CertificateException) { return extend(extended) }
            }

            if (candidates.toList().any(::tryIssuer)) return true
            for (uri in CertificateIssuers.locations(tail)) {
                if (attempts >= 4 || !visited.add(uri)) continue
                val issuers = loadIssuer(uri)
                candidates.addAll(issuers)
                if (issuers.any(::tryIssuer)) return true
            }
            return false
        }
        if (!extend(listOf(chain.first()))) throw original
    }
}
