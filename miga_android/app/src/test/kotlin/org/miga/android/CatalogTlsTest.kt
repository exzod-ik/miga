package org.miga.android

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AccessDescription
import org.bouncycastle.asn1.x509.AuthorityInformationAccess
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.math.BigInteger
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.net.URI
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Date
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

class CatalogTlsTest {
    private class Issued(val name: String, val keys: KeyPair, val cert: X509Certificate)
    private fun issue(
        name: String, parent: Issued? = null, ca: Boolean = true, expired: Boolean = false,
        location: String? = parent?.let { "http://issuer.example/${it.name}.der" }
    ): Issued {
        val keys = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        val now = System.currentTimeMillis()
        val builder = JcaX509v3CertificateBuilder(
            X500Name("CN=${parent?.name ?: name}"), BigInteger.valueOf(now),
            Date(now - 90_000), Date(now + if (expired) -1_000 else 600_000), X500Name("CN=$name"), keys.public
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(ca))
        builder.addExtension(Extension.keyUsage, true, KeyUsage(if (ca) KeyUsage.keyCertSign else KeyUsage.digitalSignature))
        if (location != null) {
            val issuer = GeneralName(GeneralName.uniformResourceIdentifier, location)
            builder.addExtension(Extension.authorityInfoAccess, false, AuthorityInformationAccess(arrayOf(
                AccessDescription(AccessDescription.id_ad_ocsp, GeneralName(GeneralName.uniformResourceIdentifier, "http://ocsp.example/")),
                AccessDescription(AccessDescription.id_ad_caIssuers, issuer)
            )))
        }
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build((parent?.keys ?: keys).private)
        return Issued(name, keys, JcaX509CertificateConverter().getCertificate(builder.build(signer)))
    }

    private val root = issue("root")
    private val upper = issue("upper", root)
    private val lower = issue("lower", upper)
    private val leaf = issue("other.example", lower, ca = false)
    private val certs = listOf(upper, lower, root).associate { "/${it.name}.der" to it.cert }

    private fun verify(chain: Array<X509Certificate>) {
        val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null)
            setCertificateEntry("root", root.cert)
        }
        val manager = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(store)
        }.trustManagers.filterIsInstance<X509TrustManager>().single()
        manager.checkServerTrusted(chain, "ECDHE_ECDSA")
    }

    @Test fun completesLeafAndPartialChainWithOnlyMissingIssuers() {
        for (count in 0..2) {
            val chain = listOf(leaf, lower, upper).take(1 + count).map { it.cert }.toTypedArray()
            val fetched = mutableListOf<String>()
            CatalogTls.complete(chain, ::verify) {
                fetched.add(it.path)
                listOf(certs.getValue(it.path))
            }
            assertEquals(listOf("/lower.der", "/upper.der").drop(count), fetched)
        }
    }

    @Test fun retriesTransientTimeoutOnceAndStillRequiresTrustedChain() {
        var attempts = 0
        CatalogTls.complete(arrayOf(leaf.cert), ::verify) {
            if (++attempts == 1) throw SocketTimeoutException()
            listOf(certs.getValue(it.path))
        }
        assertEquals(3, attempts)
        attempts = 0
        assertThrows(CertificateException::class.java) {
            CatalogTls.complete(arrayOf(leaf.cert), ::verify) {
                attempts++
                throw SocketTimeoutException()
            }
        }
        assertEquals(2, attempts)
    }

    @get:Rule val temporary = TemporaryFolder()

    @Test fun cachedIssuersSurviveRestartButNeverReplaceTrustValidation() {
        val directory = temporary.newFolder()
        CatalogTls.complete(arrayOf(leaf.cert), ::verify, directory) { listOf(certs.getValue(it.path)) }
        CatalogTls.complete(arrayOf(leaf.cert), ::verify, directory) { throw AssertionError("Unexpected fetch") }
        assertThrows(CertificateException::class.java) {
            CatalogTls.complete(arrayOf(leaf.cert), { throw CertificateException() }, directory) { emptyList() }
        }
        val impostor = issue("lower", upper)
        val cache = CertificateIssuers.Cache(directory, leaf.cert)
        cache.save(listOf(impostor.cert, upper.cert))
        assertEquals(impostor.cert, cache.read().first())
        assertThrows(CertificateException::class.java) {
            CatalogTls.complete(arrayOf(leaf.cert), ::verify, directory) { emptyList() }
        }
    }

    @Test fun aDownloadedRootDoesNotBecomeTrusted() {
        val unknown = issue("root")
        val issuer = issue("lower", unknown)
        val other = issue("other.example", issuer, ca = false)
        assertThrows(CertificateException::class.java) {
            CatalogTls.complete(arrayOf(other.cert), ::verify) { listOf(issuer.cert, unknown.cert) }
        }
    }

    @Test fun refusesWrongSignatureMissingIssuerAndExpiredCertificate() {
        val impostor = issue("lower", upper)
        for (response in listOf(listOf(impostor.cert), emptyList())) {
            assertThrows(CertificateException::class.java) {
                CatalogTls.complete(arrayOf(leaf.cert), ::verify) { response }
            }
        }
        val expired = issue("other.example", lower, ca = false, expired = true)
        assertThrows(CertificateException::class.java) {
            CatalogTls.complete(arrayOf(expired.cert), ::verify) { throw AssertionError("Unexpected fetch") }
        }
    }

    @Test fun rejectsUnsafeLocationsAndAddresses() {
        for (value in listOf("file:///tmp/x", "http://localhost/x", "http://10.0.0.1/", "http://[::1]/",
            "https://a:b@issuer.example/", "http://issuer.example:8080/", "http://printer.local/")) {
            assertFalse(value, CertificateIssuers.allowed(URI(value)))
        }
        for (ip in listOf("127.0.0.1", "192.168.5.2", "169.254.169.254", "100.64.0.1", "0.0.0.0", "172.16.9.2", "::1")) {
            assertFalse(ip, CertificateIssuers.publicAddress(InetAddress.getByName(ip)))
        }
        assertTrue(CertificateIssuers.allowed(URI("https://ca.example/issuer.crt")))
        assertTrue(CertificateIssuers.publicAddress(InetAddress.getByName("1.1.1.1")))
    }
}
