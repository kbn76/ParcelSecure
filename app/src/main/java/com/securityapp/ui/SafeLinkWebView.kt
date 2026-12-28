package com.securityapp.ui

import android.net.Uri
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.viewinterop.AndroidView
import java.util.Locale

@Composable
fun SafeLinkWebView(
    url: String,
    blockedHosts: Set<String>,
    modifier: Modifier = Modifier,
    javaScriptEnabled: Boolean = false,
    onBlockedUrl: (String) -> Unit = {},
) {
    val policy = remember(blockedHosts, onBlockedUrl) {
        NavigationPolicy(blockedHosts, onBlockedUrl)
    }

    AndroidView(
        modifier = modifier,
        factory = { context ->
            WebView(context).apply {
                settings.javaScriptEnabled = javaScriptEnabled
                settings.allowFileAccess = false
                settings.allowContentAccess = false
                settings.mixedContentMode = android.webkit.WebSettings.MIXED_CONTENT_NEVER_ALLOW
                webViewClient = SafeNavigationClient(policy)
                requestSafeLoad(url, policy, blockedHosts, javaScriptEnabled)
            }
        },
        update = { webView ->
            webView.settings.javaScriptEnabled = javaScriptEnabled
            webView.requestSafeLoad(url, policy, blockedHosts, javaScriptEnabled)
        },
    )
}

private fun WebView.requestSafeLoad(
    url: String,
    policy: NavigationPolicy,
    blockedHosts: Set<String>,
    javaScriptEnabled: Boolean,
) {
    val requestKey = LoadRequestKey(url, blockedHosts, javaScriptEnabled)
    if (tag == requestKey) return
    tag = requestKey
    if (policy.isAllowed(url)) {
        loadUrl(url)
    } else {
        policy.reportBlocked(url)
    }
}

private class SafeNavigationClient(
    private val policy: NavigationPolicy,
) : WebViewClient() {
    override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean =
        shouldBlock(request.url.toString())

    @Suppress("DEPRECATION")
    override fun shouldOverrideUrlLoading(view: WebView, url: String): Boolean = shouldBlock(url)

    private fun shouldBlock(url: String): Boolean {
        if (policy.isAllowed(url)) return false
        policy.reportBlocked(url)
        return true
    }
}

private class NavigationPolicy(
    blockedHosts: Set<String>,
    private val onBlockedUrl: (String) -> Unit,
) {
    private val normalizedBlockedHosts = blockedHosts.mapNotNull(::normalizeHost).toSet()

    fun isAllowed(url: String): Boolean {
        val uri = runCatching { Uri.parse(url) }.getOrNull() ?: return false
        val scheme = uri.scheme?.lowercase(Locale.ROOT) ?: return false
        if (scheme != "http" && scheme != "https") return false

        val host = normalizeHost(uri.host) ?: return false
        return normalizedBlockedHosts.none { blockedHost ->
            host == blockedHost || host.endsWith(".$blockedHost")
        }
    }

    fun reportBlocked(url: String) {
        onBlockedUrl(url)
    }

    private fun normalizeHost(host: String?): String? = host
        ?.trim()
        ?.trimEnd('.')
        ?.lowercase(Locale.ROOT)
        ?.takeIf(String::isNotBlank)
}

private data class LoadRequestKey(
    val url: String,
    val blockedHosts: Set<String>,
    val javaScriptEnabled: Boolean,
)