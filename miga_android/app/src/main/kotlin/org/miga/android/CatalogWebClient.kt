package org.miga.android

import android.net.http.SslError
import android.webkit.SslErrorHandler
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import java.io.IOException
import javax.net.ssl.SSLHandshakeException

internal open class CatalogWebClient(
    private val url: String,
    private val reject: (IOException) -> Unit
) : WebViewClient() {
    override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
        handler.cancel()
        if (error.url != url && error.url != view.url) return
        if (error.primaryError == SslError.SSL_UNTRUSTED)
            reject(SSLHandshakeException("Не удалось подтвердить издателя сертификата"))
        else reject(IOException("Сертификат источника правил недействителен. Проверьте адрес и дату на устройстве."))
    }

    override fun onReceivedError(view: WebView, request: WebResourceRequest, error: WebResourceError) {
        if (request.isForMainFrame && error.errorCode == ERROR_FAILED_SSL_HANDSHAKE)
            reject(SSLHandshakeException("Не удалось установить защищённое соединение"))
    }
}
