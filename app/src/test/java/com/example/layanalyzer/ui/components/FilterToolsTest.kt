package com.example.layanalyzer.ui.components

import com.example.layanalyzer.model.ProtocolNode
import org.junit.Assert.*
import org.junit.Test

class FilterToolsTest {
    @Test fun preservesPrecedenceAndNativeValues() {
        val f = filterChoices("tcp || dns", "udp && ip").map { it.second }
        assertEquals("(tcp || dns) && !(udp && ip)", f[3])
        assertEquals("(tcp || dns) || (udp && ip)", f[2])
        assertEquals("x == 0x80", ProtocolNode("", filter = "x", filterValue = "0x80").asDisplayFilter())
        assertEquals("x == 42", ProtocolNode("n: 42", filter = "x").asDisplayFilter())
        assertEquals("x == \"测试:a\\\"b\\\\c\"", ProtocolNode("n: 测试:a\"b\\c", filter = "x").asDisplayFilter())
    }

    @Test fun replacesOnlyTheLastFieldOrValue() {
        val fields = suggestions("tcp && !dns.q") { _, _, _ -> """[{"abbrev":"dns.qry.name"}]""" }
        assertEquals("tcp && !dns.qry.name", fields.single().second)
        val values = suggestions("tls.handshake.type == ") { _, _, v ->
            assertTrue(v)
            """[{"valueHints":[{"value":"1","label":"Client Hello"}]}]"""
        }
        assertEquals("tls.handshake.type == 1", values.single().second)
    }
}
