package com.example.layanalyzer.data.reference

import org.junit.Assert.*
import org.junit.Test

class ClauseDiffTest {
    @Test fun changedBitsAndAddedRows() {
        fun rows(value: String) = clauseLines("<p>IE</p><table><tr><td>bit 3</td><td>$value</td></tr></table>", false)
        val old = rows("reserved")
        val new = rows("enabled") + "new enum 12"
        assertEquals(listOf("− 2  bit 3 | reserved", "+ 2  bit 3 | enabled", "+ 3  new enum 12"), compareClauses(old, new))
        assertEquals(emptyList<String>(), compareClauses(old, old))
        assertNull(compareClauses(List(1501) { "too long" }, old))
    }
}
