// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer

import com.example.layanalyzer.data.NativeOperationCancelledException
import com.example.layanalyzer.data.PacketRepository
import com.example.layanalyzer.model.ConversationStat
import com.example.layanalyzer.model.ProtocolNode
import com.example.layanalyzer.model.extractTcpStreamIndex
import com.example.layanalyzer.ui.components.flowSelection
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class TcpStreamGraphAndSrtTest {

    private val repository = PacketRepository()

    @Test
    fun decodeTcpStreamGraphParsesAllSeriesAnomaliesAndWarnings() {
        val raw = JSONObject(
            """
            {
              "streamIndex": 7,
              "direction": 0,
              "clientEndpoint": "10.0.0.2:51234",
              "serverEndpoint": "93.184.216.34:443",
              "totalFrames": 120,
              "directionFrames": 64,
              "relativeSeqEnabled": false,
              "hasCapturedLoss": true,
              "missingHandshake": true,
              "downsampled": true,
              "stevens": [
                {"frameNumber": 10, "relTimeSec": 0.0, "seq": 100001, "len": 0},
                {"frameNumber": 12, "relTimeSec": 0.025, "seq": 100513, "len": 512}
              ],
              "anomalies": [
                {"frameNumber": 15, "relTimeSec": 0.045, "seq": 100513, "kind": "retransmission"},
                {"frameNumber": 18, "relTimeSec": 0.060, "seq": 101025, "kind": "zero_window"},
                {"frameNumber": 20, "relTimeSec": 0.080, "seq": 101025, "kind": "reset"}
              ],
              "throughput": [
                {"frameNumber": 12, "relTimeSec": 0.025, "bps": 163840.0, "avgBps": 163840.0}
              ],
              "rtt": [
                {"frameNumber": 11, "relTimeSec": 0.012, "rttMs": 12.5},
                {"frameNumber": 14, "relTimeSec": 0.038, "rttMs": 28.0}
              ],
              "rttSummary": {
                "count": 20,
                "minMs": 8.0,
                "maxMs": 48.0,
                "avgMs": 18.5,
                "p50Ms": 15.0,
                "p95Ms": 42.0
              },
              "window": [
                {"frameNumber": 12, "relTimeSec": 0.025, "windowBytes": 65536, "bytesInFlight": 1024, "scaleFactor": 128}
              ]
            }
            """.trimIndent()
        )

        val graph = repository.decodeTcpStreamGraph(raw)
        assertEquals(7, graph.streamIndex)
        assertEquals(0, graph.direction)
        assertEquals("10.0.0.2:51234", graph.clientEndpoint)
        assertEquals("93.184.216.34:443", graph.serverEndpoint)
        assertEquals(120, graph.totalFrames)
        assertEquals(64, graph.directionFrames)
        assertFalse(graph.relativeSeqEnabled)
        assertTrue(graph.hasCapturedLoss)
        assertTrue(graph.missingHandshake)
        assertTrue(graph.downsampled)

        assertEquals(2, graph.stevens.size)
        assertEquals(12L, graph.stevens[1].frameNumber)
        assertEquals(512, graph.stevens[1].len)

        assertEquals(3, graph.anomalies.size)
        assertEquals("retransmission", graph.anomalies[0].kind)
        assertEquals("zero_window", graph.anomalies[1].kind)
        assertEquals("reset", graph.anomalies[2].kind)

        assertEquals(1, graph.throughput.size)
        assertEquals(163840.0, graph.throughput[0].bps, 0.001)

        assertEquals(2, graph.rtt.size)
        assertEquals(20, graph.rttSummary.count)
        assertEquals(15.0, graph.rttSummary.p50Ms, 0.001)
        assertEquals(42.0, graph.rttSummary.p95Ms, 0.001)

        assertEquals(1, graph.window.size)
        assertEquals(65536L, graph.window[0].windowBytes)
        assertEquals(1024L, graph.window[0].bytesInFlight)
        assertEquals(128, graph.window[0].scaleFactor)
    }

    @Test
    fun decodeTcpStreamGraphRejectsCancelledAndErrors() {
        assertThrows(NativeOperationCancelledException::class.java) {
            repository.decodeTcpStreamGraph(JSONObject("""{"cancelled": true}"""))
        }
        assertThrows(IllegalStateException::class.java) {
            repository.decodeTcpStreamGraph(JSONObject("""{"error": "Invalid TCP stream filter."}"""))
        }
    }

    @Test
    fun decodeSrtReportParsesAllFourProtocolsHistogramAndPercentiles() {
        val raw = JSONObject(
            """
            {
              "totalTransactions": 15,
              "tables": [
                {
                  "protocol": "DNS",
                  "totalTransactions": 8,
                  "minMs": 2.0,
                  "maxMs": 120.0,
                  "avgMs": 25.5,
                  "p50Ms": 14.0,
                  "p95Ms": 95.0,
                  "histogram": [
                    {"label": "<10ms", "count": 3},
                    {"label": "10-50ms", "count": 4},
                    {"label": "50-200ms", "count": 1},
                    {"label": "200ms-1s", "count": 0},
                    {"label": ">1s", "count": 0}
                  ],
                  "procedures": [
                    {
                      "procedure": "A",
                      "count": 6,
                      "minMs": 2.0,
                      "maxMs": 120.0,
                      "avgMs": 28.0,
                      "p50Ms": 15.0,
                      "p95Ms": 110.0,
                      "maxFrameNumber": 44,
                      "filter": "dns.qry.type == 1"
                    }
                  ]
                },
                {"protocol": "HTTP", "totalTransactions": 4, "histogram": [], "procedures": []},
                {"protocol": "SIP", "totalTransactions": 2, "histogram": [], "procedures": []},
                {"protocol": "Diameter", "totalTransactions": 1, "histogram": [], "procedures": []}
              ]
            }
            """.trimIndent()
        )

        val report = repository.decodeSrtReport(raw)
        assertEquals(15, report.totalTransactions)
        assertEquals(listOf("DNS", "HTTP", "SIP", "Diameter"), report.tables.map { it.protocol })

        val dns = report.tables.first()
        assertEquals(8, dns.totalTransactions)
        assertEquals(14.0, dns.p50Ms, 0.001)
        assertEquals(95.0, dns.p95Ms, 0.001)
        assertEquals(5, dns.histogram.size)
        assertEquals("<10ms", dns.histogram[0].label)
        assertEquals(3, dns.histogram[0].count)

        assertEquals(1, dns.procedures.size)
        val proc = dns.procedures[0]
        assertEquals("A", proc.procedure)
        assertEquals(44L, proc.maxFrameNumber)
        assertEquals("dns.qry.type == 1", proc.filter)
    }

    @Test
    fun decodeSrtReportHandlesEmptyAndFailures() {
        val empty = repository.decodeSrtReport(JSONObject("""{}"""))
        assertEquals(0, empty.totalTransactions)
        assertTrue(empty.tables.isEmpty())

        assertThrows(NativeOperationCancelledException::class.java) {
            repository.decodeSrtReport(JSONObject("""{"cancelled": true}"""))
        }
        assertThrows(IllegalStateException::class.java) {
            repository.decodeSrtReport(JSONObject("""{"error": "No capture is open."}"""))
        }
    }

    @Test
    fun extractTcpStreamIndexAndFlowSelectionWorkAcrossCases() {
        val tree = ProtocolNode(
            label = "Frame",
            children = listOf(
                ProtocolNode(
                    label = "Transmission Control Protocol",
                    filter = "tcp",
                    children = listOf(
                        ProtocolNode(label = "[Stream index: 12]", filter = "tcp.stream", filterValue = "12")
                    )
                )
            )
        )
        assertEquals(12, extractTcpStreamIndex(tree))
        assertNull(extractTcpStreamIndex(ProtocolNode(label = "UDP", filter = "udp")))
        assertNull(extractTcpStreamIndex(null))

        val tcpV4 = ConversationStat(
            type = "TCP",
            endpointA = "192.168.1.10",
            endpointB = "93.184.216.34",
            portA = 50000,
            portB = 443,
            packets = 10,
            bytes = 1000,
            startTime = 0.0,
            duration = 1.0,
            aToBPackets = 5,
            bToAPackets = 5
        )
        assertEquals(
            "(ip.src == 192.168.1.10 && ip.dst == 93.184.216.34 && tcp.srcport == 50000 && tcp.dstport == 443) || (ip.src == 93.184.216.34 && ip.dst == 192.168.1.10 && tcp.srcport == 443 && tcp.dstport == 50000)",
            tcpV4.flowSelection()
        )

        val tcpV6 = tcpV4.copy(type = "TCP", endpointA = "2001:db8::1", endpointB = "2001:db8::2")
        assertTrue(tcpV6.flowSelection().contains("ipv6.src == 2001:db8::1"))
        assertTrue(tcpV6.flowSelection().contains("tcp.dstport == 443"))
    }
}
