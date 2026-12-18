package com.example.layanalyzer.data

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.time.Instant
import java.util.Base64
import java.util.zip.GZIPInputStream
import java.util.zip.InflaterInputStream
import org.brotli.dec.BrotliInputStream

class WebMessage {
    val headers = mutableListOf<Pair<String, String>>()
    internal val bytes = ByteArrayOutputStream()
    fun header(name: String) = headers.firstOrNull { it.first.equals(name, true) }?.second.orEmpty()
    fun cookies() = headers.filter { it.first.equals("cookie", true) || it.first.equals("set-cookie", true) }
        .flatMap { if (it.first.equals("cookie", true)) it.second.split(';') else listOf(it.second.substringBefore(';')) }
        .map { it.substringBefore('=').trim() to it.substringAfter('=', "") }

    fun preview(): ByteArray {
        var data = bytes.toByteArray()
        if (data.isEmpty()) return data
        for (encoding in header("content-encoding").lowercase().split(',').asReversed().take(3)) {
            val input = when (encoding.trim()) {
                "gzip" -> if (data.firstOrNull() == 0x1f.toByte()) GZIPInputStream(data.inputStream()) else continue
                "deflate" -> InflaterInputStream(data.inputStream())
                "br" -> BrotliInputStream(data.inputStream())
                else -> continue
            }
            data = input.use {
                val output = ByteArrayOutputStream()
                val block = ByteArray(8192)
                while (true) {
                    val size = it.read(block)
                    if (size < 0) break
                    require(output.size() + size <= 1024 * 1024)
                    output.write(block, 0, size)
                }
                output.toByteArray()
            }
        }
        return data
    }
}

class WebExchange(val tcp: Int, val stream: Int, val frame: Long, val epoch: Double,
                  val opcode: Int, val clientPort: Int, val masked: Boolean) {
    val request = WebMessage()
    val response = WebMessage()
    var method = ""
    var url = ""
    var status = 0
    var responseFrame = 0L
    var elapsed = 0.0
    var limited = false
    val version get() = if (stream > 0) "HTTP/2" else "HTTP/1.1"
    val title get() = if (opcode >= 0) "WS $opcode " + (if (masked) "C → S" else "S → C")
        else "$version · $tcp/$stream  $method $url  $status"
    fun query() = url.substringAfter('?', "").substringBefore('#').split('&').filter(String::isNotEmpty)
        .map { it.substringBefore('=') to it.substringAfter('=', "") }

    fun curl(): String {
        require(!limited && method.matches(Regex("[A-Za-z]+")) && (url.startsWith("https://") || url.startsWith("http://")))
        fun quote(s: String) = "'" + s.replace("'", "'\\''") + "'"
        val data = request.bytes.toByteArray()
        return buildString {
            if (data.isNotEmpty()) append("printf %s '").append(Base64.getEncoder().encodeToString(data)).append("' | base64 -d | ")
            append("curl -q --globoff --proto '=http,https' -X ").append(quote(method))
            for ((key, value) in request.headers) {
                if (key.startsWith(':') || key.lowercase() in setOf("transfer-encoding", "content-length")) continue
                require(key.matches(Regex("[A-Za-z0-9_.-]+")) && value.none { it in "\r\n\u0000" })
                append(" -H ").append(quote("$key: $value"))
            }
            if (data.isNotEmpty()) append(" --data-binary @-")
            append(" -- ").append(quote(url))
        }
    }

    fun har(): String {
        fun pairs(list: List<Pair<String, String>>) = JSONArray(list.map { (name, value) ->
            JSONObject().put("name", name).put("value", value)
        })
        fun message(m: WebMessage) = JSONObject().put("httpVersion", version).put("headers", pairs(m.headers))
            .put("cookies", pairs(m.cookies())).put("headersSize", -1).put("bodySize", m.bytes.size())
        val req = message(request).put("method", method).put("url", url).put("queryString", pairs(query()))
        if (request.bytes.size() > 0) req.put("postData", JSONObject().put("mimeType", request.header("content-type"))
            .put("text", request.bytes.toString("UTF-8")))
        val res = message(response).put("status", status).put("statusText", "").put("redirectURL", response.header("location"))
            .put("content", JSONObject().put("size", response.bytes.size()).put("mimeType", response.header("content-type"))
                .put("encoding", "base64").put("text", Base64.getEncoder().encodeToString(response.bytes.toByteArray())))
        val entry = JSONObject().put("startedDateTime", Instant.ofEpochMilli((epoch * 1000).toLong()).toString())
            .put("time", elapsed).put("request", req).put("response", res).put("cache", JSONObject())
            .put("timings", JSONObject().put("send", 0).put("wait", elapsed).put("receive", 0))
        return JSONObject().put("log", JSONObject().put("version", "1.2").put("entries", JSONArray().put(entry))
            .put("creator", JSONObject().put("name", "LayerAnalyzer").put("version", "1"))).toString()
    }

    companion object {
        fun parse(rows: JSONArray?): List<WebExchange> {
            val exchanges = mutableListOf<WebExchange>()
            val streams = mutableMapOf<Pair<Int, Long>, WebExchange>()
            for (i in 0 until (rows?.length() ?: 0)) {
                val row = rows!!.getJSONObject(i)
                val data = row.getJSONObject("data")
                fun strings(key: String): List<String> {
                    val list = data.optJSONArray(key) ?: return emptyList()
                    return List(list.length()) { list.getString(it) }
                }
                val tcp = row.getInt("tcp")
                val frame = row.getLong("frame")
                val stream = row.optInt("stream", -1)
                val opcode = row.optInt("opcode", -1)
                val status = row.optInt("status", -1)
                val src = row.optInt("source")
                val time = row.optDouble("epoch", 0.0)
                val key = tcp to if (stream > 0) stream.toLong() else -row.optLong("request", -1).takeIf { it > 0 }.let { it ?: frame }
                val item = streams[key]?.takeIf { opcode < 0 } ?: WebExchange(tcp, stream, frame, time, opcode,
                    if (status > 0) -1 else src, row.optBoolean("masked")).also {
                    exchanges += it
                    if (opcode < 0) streams[key] = it
                }
                val reply = status > 0 || src != item.clientPort
                val m = if (reply) item.response else item.request
                m.headers += strings("names").zip(strings("values"))
                for (line in strings("headers")) if (':' in line) m.headers += line.substringBefore(':') to line.substringAfter(':').trim()
                if (status > 0) {
                    item.status = status
                    item.responseFrame = frame
                    item.elapsed = ((time - item.epoch) * 1000).coerceAtLeast(0.0)
                }
                val method = strings("method").firstOrNull() ?: m.header(":method")
                if (method.isNotBlank()) {
                    item.method = method
                    val path = strings("path").firstOrNull() ?: m.header(":path")
                    val host = strings("host").firstOrNull() ?: m.header(":authority")
                    val scheme = strings("scheme").firstOrNull()?.substringBefore("://") ?: if (row.optBoolean("tls")) "https" else "http"
                    item.url = if (path.startsWith("http://") || path.startsWith("https://")) path else "$scheme://$host$path"
                }
                val bytes = Base64.getDecoder().decode(data.optString("body"))
                if (row.optBoolean("clipped") || m.bytes.size() + bytes.size > 512 * 1024) item.limited = true
                else if (!item.limited) m.bytes.write(bytes)
            }
            return exchanges
        }
    }
}
