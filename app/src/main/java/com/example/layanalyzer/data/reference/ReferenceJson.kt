// Licensed under GNU GPL version 3; see LICENSE.
package com.example.layanalyzer.data.reference

import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

/** The signing subset: scalar Unicode, safe integers, no duplicate keys or floats. */
object ReferenceJson {
    private const val MAX_INTEGER = 9007199254740991L

    fun decode(bytes: ByteArray): Any? {
        require(bytes.size <= 16 * 1024 * 1024) { "JSON size exceeded" }
        val text = Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()
        return Parser(text).parse()
    }

    fun encode(value: Any?): String = when (value) {
        null -> "null"
        is String -> quote(value)
        is Boolean -> value.toString()
        is Long -> { require(value in -MAX_INTEGER..MAX_INTEGER); value.toString() }
        is Int -> value.toString()
        is List<*> -> value.joinToString(",", "[", "]") { encode(it) }
        is Map<*, *> -> {
            require(value.keys.all { it is String })
            value.keys.map { it as String }.sortedWith { a, b ->
                val ac = a.codePoints().toArray()
                val bc = b.codePoints().toArray()
                var difference = 0
                for (i in 0 until minOf(ac.size, bc.size)) {
                    difference = ac[i].compareTo(bc[i])
                    if (difference != 0) break
                }
                if (difference == 0) ac.size.compareTo(bc.size) else difference
            }.joinToString(",", "{", "}") { quote(it) + ":" + encode(value[it]) }
        }
        else -> throw IllegalArgumentException("Unsupported signing value")
    }

    private fun quote(text: String): String = buildString {
        validateUnicode(text)
        append('"')
        for (char in text) when (char.code) {
            34, 92 -> { append(92.toChar()); append(char) }
            8, 12, 10, 13, 9 -> {
                append(92.toChar())
                append(mapOf(8 to 'b', 12 to 'f', 10 to 'n', 13 to 'r', 9 to 't').getValue(char.code))
            }
            else -> if (char.code < 32) {
                append(92.toChar()); append('u'); append(char.code.toString(16).padStart(4, '0'))
            } else append(char)
        }
        append('"')
    }

    private fun validateUnicode(text: String) {
        var index = 0
        while (index < text.length) {
            val char = text[index++]
            if (char.isHighSurrogate()) {
                require(index < text.length && text[index++].isLowSurrogate()) { "Unpaired Unicode surrogate" }
            } else require(!char.isLowSurrogate()) { "Unpaired Unicode surrogate" }
        }
    }

    private class Parser(private val text: String) {
        private var at = 0
        fun parse(): Any? = value(0).also { space(); require(at == text.length) { "Trailing JSON data" } }
        private fun space() { while (at < text.length && text[at] in " \t\r\n") at++ }
        private fun take(char: Char): Boolean {
            space()
            return if (at < text.length && text[at] == char) { at++; true } else false
        }
        private fun value(depth: Int): Any? {
            require(depth <= 64) { "JSON depth exceeded" }
            space()
            require(at < text.length) { "Missing JSON value" }
            return when (text[at]) {
                '{' -> {
                    at++
                    val map = linkedMapOf<String, Any?>()
                    if (!take('}')) do {
                        space()
                        val key = string()
                        require(!map.containsKey(key)) { "Duplicate JSON property" }
                        require(take(':'))
                        map[key] = value(depth + 1)
                        require(map.size <= 100000)
                    } while (!take('}').also { if (!it) require(take(',')) })
                    map
                }
                '[' -> {
                    at++
                    val list = mutableListOf<Any?>()
                    if (!take(']')) do {
                        list.add(value(depth + 1))
                        require(list.size <= 100000)
                    } while (!take(']').also { if (!it) require(take(',')) })
                    list
                }
                '"' -> string()
                't' -> literal("true", true)
                'f' -> literal("false", false)
                'n' -> literal("null", null)
                else -> {
                    val start = at
                    if (text[at] == '-') at++
                    require(at < text.length && text[at] in '0'..'9')
                    if (text[at] == '0') at++ else while (at < text.length && text[at] in '0'..'9') at++
                    val integer = text.substring(start, at).toLongOrNull()
                    require(integer != null && integer in -MAX_INTEGER..MAX_INTEGER) { "Unsafe integer" }
                    integer
                }
            }
        }
        private fun literal(word: String, result: Any?): Any? {
            require(text.startsWith(word, at)); at += word.length; return result
        }
        private fun string(): String {
            require(at < text.length && text[at++] == '"')
            val result = StringBuilder()
            while (at < text.length) {
                val char = text[at++]
                if (char == '"') return result.toString().also { validateUnicode(it) }
                require(char.code >= 32) { "Unescaped control character" }
                if (char != '\\') result.append(char) else {
                    require(at < text.length)
                    result.append(when (text[at++]) {
                        '"' -> '"'; '\\' -> '\\'; '/' -> '/'; 'b' -> '\b'; 'f' -> '\u000c'
                        'n' -> '\n'; 'r' -> '\r'; 't' -> '\t'
                        'u' -> {
                            require(at + 4 <= text.length)
                            val hex = text.substring(at, at + 4)
                            require(hex.all { it in "0123456789abcdefABCDEF" })
                            at += 4; hex.toInt(16).toChar()
                        }
                        else -> throw IllegalArgumentException("Invalid JSON escape")
                    })
                }
            }
            throw IllegalArgumentException("Unterminated JSON string")
        }
    }
}
