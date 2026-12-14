package org.miga.android

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.graphics.Bitmap
import android.graphics.Color
import android.os.Handler
import android.os.Looper
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.WebView
import android.webkit.WebViewClient
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import org.json.JSONTokener
import java.io.IOException
import java.net.URL

internal class CatalogBrowser(private val context: Context) {
    private val gate = Mutex()
    private var browser: WebView? = null
    private var active: CompletableDeferred<String>? = null
    private var closed = false

    suspend fun load(url: String): String = gate.withLock {
        val target = URL(url)
        try {
            withContext(Dispatchers.IO) { CatalogTls.prepare(target, context.cacheDir) }
            withContext(Dispatchers.Main.immediate) { navigate(url) }
        } catch (failure: IOException) {
            CatalogTls.invalidate(target)
            throw IOException("Не удалось установить защищённое соединение с источником правил. Проверьте адрес, доступность сайта и его сертификат.", failure)
        }
    }

    private fun create(): WebView {
        val activity = context.findActivity() ?: throw IllegalStateException("Нет активного окна для загрузки каталога")
        val parent = activity.findViewById<ViewGroup>(android.R.id.content) ?: activity.window.decorView as ViewGroup
        val web = WebView(activity)
        web.setBackgroundColor(Color.TRANSPARENT)
        web.alpha = 0f
        web.isClickable = false
        web.isFocusable = false
        web.settings.javaScriptEnabled = true
        web.settings.domStorageEnabled = true
        CookieManager.getInstance().apply {
            setAcceptCookie(true)
            setAcceptThirdPartyCookies(web, true)
        }
        parent.addView(web, ViewGroup.LayoutParams(1, 1))
        return web
    }

    fun close() {
        closed = true
        active?.cancel()
        destroyBrowser()
    }

    private fun destroyBrowser() {
        val web = browser ?: return
        browser = null
        (web.parent as? ViewGroup)?.removeView(web)
        web.stopLoading()
        web.destroy()
    }

    private suspend fun navigate(url: String): String {
        check(!closed) { "Каталог закрыт" }
        val web = browser ?: create().also { browser = it }
        val result = CompletableDeferred<String>()
        active = result
        val handler = Handler(Looper.getMainLooper())
        var generation = 0
        var inspected = 0

        fun inspect(page: Int) {
            if (!result.isActive || generation != page) return
            web.evaluateJavascript(Extract) { value ->
                if (!result.isActive || generation != page) return@evaluateJavascript
                val text = decode(value)
                if (isCatalog(text)) result.complete(text)
                else handler.postDelayed({ inspect(page) }, PollMs)
            }
        }

        web.webViewClient = object : CatalogWebClient(url, { result.completeExceptionally(it) }) {
            override fun onPageStarted(view: WebView, url: String, favicon: Bitmap?) {
                generation++
                handler.removeCallbacksAndMessages(null)
            }

            override fun onPageFinished(view: WebView, url: String) {
                if (generation == inspected || view.url != url) return
                inspected = generation
                inspect(generation)
            }
        }
        var success = false
        try {
            web.loadUrl(url)
            val text = withTimeoutOrNull(TimeoutMs) { result.await() }
                ?: throw IllegalStateException("Источник не вернул каталог")
            success = true
            return text
        } finally {
            handler.removeCallbacksAndMessages(null)
            result.cancel()
            active = null
            if (success && browser === web) {
                web.webViewClient = WebViewClient()
                web.clearHistory()
            } else destroyBrowser()
            CookieManager.getInstance().flush()
        }
    }

    private fun decode(value: String?): String {
        if (value.isNullOrEmpty() || value == "null") return ""
        return try {
            (JSONTokener(value).nextValue() as? String).orEmpty()
        } catch (_: Exception) {
            ""
        }
    }

    private fun isCatalog(text: String): Boolean {
        val value = text.trim()
        if (value.length > MaxLength || !value.startsWith("{")) return false
        return try {
            JSONObject(value).let { it.has("lists") || it.has("update") }
        } catch (_: Exception) {
            false
        }
    }

    private fun Context.findActivity(): Activity? = when (this) {
        is Activity -> this
        is ContextWrapper -> baseContext.findActivity()
        else -> null
    }

    private companion object {
        const val TimeoutMs = 30_000L
        const val PollMs = 200L
        const val MaxLength = 2_000_000

        private val Extract = """
            (() => {
              try {
                const pre = document.querySelector('pre');
                let text = pre && pre.textContent ? pre.textContent : '';
                if (!text && document.body) text = document.body.innerText || document.body.textContent || '';
                return text || '';
              } catch (e) { return ''; }
            })()
        """.trimIndent()
    }
}
