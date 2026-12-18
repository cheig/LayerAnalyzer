package com.example.layanalyzer.ui.components

import android.content.Context
import android.net.Uri
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.webkit.WebViewAssetLoader
import com.example.layanalyzer.data.reference.storage.REFERENCE_READER_KEY
import java.io.File
import java.io.IOException

internal data class ReferenceSectionLink(val sectionId: String, val anchor: String? = null) {
    companion object {
        fun parse(uri: Uri): ReferenceSectionLink? {
            if (uri.scheme != "ref" || uri.encodedAuthority != "section" || uri.encodedQuery != null) return null
            val section = uri.encodedPath?.removePrefix("/")?.takeIf(REFERENCE_READER_KEY::matches) ?: return null
            val anchor = uri.encodedFragment
            if (anchor != null && !REFERENCE_READER_KEY.matches(anchor)) return null
            return ReferenceSectionLink(section, anchor)
        }
    }
}

private val oldRfcLink = Regex(" href=\"ref://anchor/([a-zA-Z0-9][a-zA-Z0-9._-]{0,127})\"")

internal fun offlineReferenceHtml(
    html: String, anchors: Map<String, String>, background: String, foreground: String, linkColor: String, dark: Boolean
): ByteArray {
    // Existing RFC slices store anchor links. Resolve them through the same installed index.
    val linked = oldRfcLink.replace(html) { match ->
        val anchor = match.groupValues[1]
        val section = anchors[anchor]?.takeIf(REFERENCE_READER_KEY::matches)
        if (section == null) "" else " href=\"ref://section/$section#$anchor\""
    }
    val css = "<style>:root{color-scheme:${if (dark) "dark" else "light"}}" +
        "body{margin:1rem;background:$background;color:$foreground}" +
        "a{color:$linkColor}.table-scroll{display:block;max-width:100%;overflow-x:auto}" +
        "table{width:max-content;min-width:100%;overflow-wrap:normal}</style>"
    return linked.replaceFirst("</head>", "$css</head>").toByteArray(Charsets.UTF_8)
}

internal class OfflineReferenceWebClient(
    val fileKey: String,
    html: ByteArray,
    media: (String) -> File?,
    private val follow: (ReferenceSectionLink) -> Unit,
    private val onVisible: () -> Unit
) : WebViewClient() {
    private val page = "sections/$fileKey.html"
    private val loader = WebViewAssetLoader.Builder().addPathHandler("/reader/") { path ->
        if (path == page) WebResourceResponse("text/html", "UTF-8", html.inputStream())
        else if (path.startsWith("media/")) {
            val name = path.removePrefix("media/")
            val mime = when (name.substringAfterLast('.')) {
                "png" -> "image/png"
                "jpg", "jpeg" -> "image/jpeg"
                "gif" -> "image/gif"
                else -> null
            }
            if (mime == null || !REFERENCE_READER_KEY.matches(name)) null else try {
                media(name)?.let { WebResourceResponse(mime, null, it.inputStream()) }
            } catch (_: IOException) { null }
        } else null
    }.build()

    fun url(anchor: String?): String = Uri.Builder().scheme("https").authority(HOST)
        .path("/reader/$page").fragment(anchor).build().toString()

    override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
        val uri = request.url
        if (request.isForMainFrame && uri.scheme == "https" && uri.encodedAuthority == HOST &&
            uri.encodedPath == "/reader/$page" && uri.encodedQuery == null &&
            uri.encodedFragment?.let(REFERENCE_READER_KEY::matches) == true
        ) {
            return false
        }
        if (request.isForMainFrame) ReferenceSectionLink.parse(uri)?.let(follow)
        return true
    }

    override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse =
        response(request.url, request.method, request.isForMainFrame)

    internal fun response(uri: Uri, method: String, mainFrame: Boolean): WebResourceResponse {
        val path = uri.encodedPath
        val permitted = if (mainFrame) path == "/reader/$page" else path?.startsWith("/reader/media/") == true
        if (method == "GET" && uri.scheme == "https" && uri.encodedAuthority == HOST &&
            uri.encodedQuery == null && permitted && path?.contains('%') == false
        ) loader.shouldInterceptRequest(uri)?.let { return it }
        // A miss must never fall through to WebView networking or another URL scheme.
        return WebResourceResponse("text/plain", "UTF-8", 403, "Forbidden", emptyMap(), byteArrayOf().inputStream())
    }

    override fun onPageCommitVisible(view: WebView, url: String) {
        if (Uri.parse(url).encodedPath == "/reader/$page") onVisible()
    }

    private companion object {
        const val HOST = WebViewAssetLoader.DEFAULT_DOMAIN
    }
}

internal fun offlineReferenceWebView(context: Context, client: OfflineReferenceWebClient): WebView = WebView(context).apply {
    settings.apply {
        javaScriptEnabled = false
        allowFileAccess = false
        allowContentAccess = false
        blockNetworkLoads = true
        javaScriptCanOpenWindowsAutomatically = false
        setSupportMultipleWindows(false)
    }
    webViewClient = client
}
