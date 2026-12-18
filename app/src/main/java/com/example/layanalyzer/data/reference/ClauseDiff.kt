package com.example.layanalyzer.data.reference

import org.jsoup.Jsoup

internal fun clauseLines(raw: String, plain: Boolean): List<String> {
    val lines = if (plain) raw.lineSequence() else {
        val body = Jsoup.parseBodyFragment(raw).body()
        body.select("tr").forEach { row -> row.text(row.children().joinToString(" | ") { it.text() }) }
        body.select("p,tr,li,h1,h2,h3,h4,h5,h6,pre").asSequence().map { it.text() }
    }
    return lines.map { it.trimEnd() }.filter { it.isNotBlank() }.take(1501).toList()
}

/** Exact line LCS, including table rows. Reject oversized inputs before allocating the matrix. */
internal fun compareClauses(old: List<String>, new: List<String>): List<String>? {
    if (maxOf(old.size, new.size) > 1500 || old.isEmpty() || new.isEmpty()) return null
    val lengths = Array(old.size + 1) { IntArray(new.size + 1) }
    for (i in old.indices.reversed()) for (j in new.indices.reversed()) {
        lengths[i][j] = if (old[i] == new[j]) 1 + lengths[i + 1][j + 1]
            else maxOf(lengths[i + 1][j], lengths[i][j + 1])
    }
    var i = 0
    var j = 0
    return buildList {
        while (i < old.size || j < new.size) {
            when {
                i < old.size && j < new.size && old[i] == new[j] -> { i++; j++ }
                j == new.size || i < old.size && lengths[i + 1][j] >= lengths[i][j + 1] ->
                    add("− " + (i + 1) + "  " + old[i++])
                else -> add("+ " + (j + 1) + "  " + new[j++])
            }
        }
    }
}
