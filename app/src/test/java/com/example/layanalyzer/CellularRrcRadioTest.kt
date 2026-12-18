// Copyright (c) 2026 cheig
// LayerAnalyzer - https://github.com/cheig/LayerAnalyzer
// Licensed under GNU GPL version 3; see LICENSE.

package com.example.layanalyzer

import com.example.layanalyzer.data.CellularRrcRadioMath
import com.example.layanalyzer.data.NativeOperationCancelledException
import com.example.layanalyzer.data.PacketRepository
import com.example.layanalyzer.model.CellularRat
import com.example.layanalyzer.model.RrcMetricKind
import com.example.layanalyzer.model.RrcMobilityEventType
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class CellularRrcRadioTest {

    private val repository = PacketRepository()

    @Test
    fun lteTs36133ConversionsAndBoundsAreExact() {
        // RSRP (0..97)
        assertNull(CellularRrcRadioMath.lteRsrp(-1))
        assertNull(CellularRrcRadioMath.lteRsrp(98))
        CellularRrcRadioMath.lteRsrp(0)!!.let {
            assertEquals(-140.0, it.value, 0.001)
            assertEquals("< -140 dBm (idx 0)", it.formatted)
        }
        CellularRrcRadioMath.lteRsrp(1)!!.let {
            assertEquals(-140.0, it.value, 0.001)
            assertEquals("-140 dBm (idx 1)", it.formatted)
        }
        CellularRrcRadioMath.lteRsrp(43)!!.let {
            assertEquals(-98.0, it.value, 0.001)
            assertEquals("-98 dBm (idx 43)", it.formatted)
        }
        CellularRrcRadioMath.lteRsrp(44)!!.let {
            assertEquals(-97.0, it.value, 0.001)
            assertEquals("-97 dBm (idx 44)", it.formatted)
        }
        CellularRrcRadioMath.lteRsrp(96)!!.let {
            assertEquals(-45.0, it.value, 0.001)
            assertEquals("-45 dBm (idx 96)", it.formatted)
        }
        CellularRrcRadioMath.lteRsrp(97)!!.let {
            assertEquals(-44.0, it.value, 0.001)
            assertEquals(">= -44 dBm (idx 97)", it.formatted)
        }

        // RSRQ (0..34)
        assertNull(CellularRrcRadioMath.lteRsrq(-1))
        assertNull(CellularRrcRadioMath.lteRsrq(35))
        CellularRrcRadioMath.lteRsrq(0)!!.let {
            assertEquals(-19.5, it.value, 0.001)
            assertEquals("< -19.5 dB (idx 0)", it.formatted)
        }
        CellularRrcRadioMath.lteRsrq(1)!!.let {
            assertEquals(-19.5, it.value, 0.001)
            assertEquals("-19.5 dB (idx 1)", it.formatted)
        }
        CellularRrcRadioMath.lteRsrq(20)!!.let {
            assertEquals(-10.0, it.value, 0.001)
            assertEquals("-10.0 dB (idx 20)", it.formatted)
        }
        CellularRrcRadioMath.lteRsrq(33)!!.let {
            assertEquals(-3.5, it.value, 0.001)
            assertEquals("-3.5 dB (idx 33)", it.formatted)
        }
        CellularRrcRadioMath.lteRsrq(34)!!.let {
            assertEquals(-3.0, it.value, 0.001)
            assertEquals(">= -3.0 dB (idx 34)", it.formatted)
        }

        // RS-SINR (0..127)
        assertNull(CellularRrcRadioMath.lteSinr(-1))
        assertNull(CellularRrcRadioMath.lteSinr(128))
        CellularRrcRadioMath.lteSinr(0)!!.let {
            assertEquals(-23.0, it.value, 0.001)
            assertEquals("< -23.0 dB (idx 0)", it.formatted)
        }
        CellularRrcRadioMath.lteSinr(1)!!.let {
            assertEquals(-23.0, it.value, 0.001)
            assertEquals("-23.0 dB (idx 1)", it.formatted)
        }
        CellularRrcRadioMath.lteSinr(47)!!.let {
            assertEquals(0.0, it.value, 0.001)
            assertEquals("0.0 dB (idx 47)", it.formatted)
        }
        CellularRrcRadioMath.lteSinr(126)!!.let {
            assertEquals(39.5, it.value, 0.001)
            assertEquals("39.5 dB (idx 126)", it.formatted)
        }
        CellularRrcRadioMath.lteSinr(127)!!.let {
            assertEquals(40.0, it.value, 0.001)
            assertEquals(">= 40.0 dB (idx 127)", it.formatted)
        }
    }

    @Test
    fun nrTs38133ConversionsAndBoundsAreExact() {
        // SS-RSRP (0..127)
        assertNull(CellularRrcRadioMath.nrRsrp(-1))
        assertNull(CellularRrcRadioMath.nrRsrp(128))
        CellularRrcRadioMath.nrRsrp(0)!!.let {
            assertEquals(-156.0, it.value, 0.001)
            assertEquals("< -156 dBm (idx 0)", it.formatted)
        }
        CellularRrcRadioMath.nrRsrp(1)!!.let {
            assertEquals(-156.0, it.value, 0.001)
            assertEquals("-156 dBm (idx 1)", it.formatted)
        }
        CellularRrcRadioMath.nrRsrp(60)!!.let {
            assertEquals(-97.0, it.value, 0.001)
            assertEquals("-97 dBm (idx 60)", it.formatted)
        }
        CellularRrcRadioMath.nrRsrp(126)!!.let {
            assertEquals(-31.0, it.value, 0.001)
            assertEquals("-31 dBm (idx 126)", it.formatted)
        }
        CellularRrcRadioMath.nrRsrp(127)!!.let {
            assertEquals(-31.0, it.value, 0.001)
            assertEquals(">= -31 dBm (idx 127)", it.formatted)
        }

        // SS-RSRQ (0..127)
        assertNull(CellularRrcRadioMath.nrRsrq(-1))
        assertNull(CellularRrcRadioMath.nrRsrq(128))
        CellularRrcRadioMath.nrRsrq(0)!!.let {
            assertEquals(-43.0, it.value, 0.001)
            assertEquals("< -43.0 dB (idx 0)", it.formatted)
        }
        CellularRrcRadioMath.nrRsrq(1)!!.let {
            assertEquals(-43.0, it.value, 0.001)
            assertEquals("-43.0 dB (idx 1)", it.formatted)
        }
        CellularRrcRadioMath.nrRsrq(87)!!.let {
            assertEquals(0.0, it.value, 0.001)
            assertEquals("0.0 dB (idx 87)", it.formatted)
        }
        CellularRrcRadioMath.nrRsrq(126)!!.let {
            assertEquals(19.5, it.value, 0.001)
            assertEquals("19.5 dB (idx 126)", it.formatted)
        }
        CellularRrcRadioMath.nrRsrq(127)!!.let {
            assertEquals(20.0, it.value, 0.001)
            assertEquals(">= 20.0 dB (idx 127)", it.formatted)
        }

        // SS-SINR (0..127)
        assertNull(CellularRrcRadioMath.nrSinr(-1))
        assertNull(CellularRrcRadioMath.nrSinr(128))
        CellularRrcRadioMath.nrSinr(0)!!.let {
            assertEquals(-23.0, it.value, 0.001)
            assertEquals("< -23.0 dB (idx 0)", it.formatted)
        }
        CellularRrcRadioMath.nrSinr(1)!!.let {
            assertEquals(-23.0, it.value, 0.001)
            assertEquals("-23.0 dB (idx 1)", it.formatted)
        }
        CellularRrcRadioMath.nrSinr(47)!!.let {
            assertEquals(0.0, it.value, 0.001)
            assertEquals("0.0 dB (idx 47)", it.formatted)
        }
        CellularRrcRadioMath.nrSinr(126)!!.let {
            assertEquals(39.5, it.value, 0.001)
            assertEquals("39.5 dB (idx 126)", it.formatted)
        }
        CellularRrcRadioMath.nrSinr(127)!!.let {
            assertEquals(40.0, it.value, 0.001)
            assertEquals(">= 40.0 dB (idx 127)", it.formatted)
        }

        assertEquals(
            "-97 dBm (idx 44)",
            CellularRrcRadioMath.formatMetric(CellularRat.LTE, RrcMetricKind.RSRP, 44)
        )
        assertNull(CellularRrcRadioMath.formatMetric(CellularRat.NR, RrcMetricKind.RSRP, 200))
    }

    @Test
    fun decodeCellularRrcReportParsesSamplesHandoversAndTruncations() {
        val raw = JSONObject(
            """
            {
              "totalRrcFrames": 42,
              "samplesTruncated": true,
              "eventsTruncated": false,
              "samples": [
                {
                  "frameNumber": 10,
                  "relTimeSec": 1.25,
                  "rat": "LTE",
                  "isServing": true,
                  "pci": null,
                  "arfcn": 1850,
                  "rsrpIndex": 44,
                  "rsrqIndex": 20,
                  "sinrIndex": 55,
                  "fieldAbbrev": "lte-rrc.rsrpResult"
                },
                {
                  "frameNumber": 10,
                  "relTimeSec": 1.25,
                  "rat": "LTE",
                  "isServing": false,
                  "pci": 302,
                  "arfcn": 1850,
                  "rsrpIndex": 50,
                  "fieldAbbrev": "lte-rrc.rsrpResult"
                },
                {
                  "frameNumber": 24,
                  "relTimeSec": 3.5,
                  "rat": "NR",
                  "isServing": true,
                  "pci": 501,
                  "arfcn": 633984,
                  "rsrpIndex": 65,
                  "rsrqIndex": 77,
                  "sinrIndex": 67,
                  "fieldAbbrev": "nr-rrc.rsrp"
                },
                {
                  "frameNumber": 25,
                  "relTimeSec": 3.6,
                  "rat": "LTE",
                  "isServing": true,
                  "rsrpIndex": 255,
                  "fieldAbbrev": "lte-rrc.rsrpResult"
                }
              ],
              "events": [
                {
                  "frameNumber": 10,
                  "relTimeSec": 1.25,
                  "rat": "LTE",
                  "eventType": "MeasurementReport",
                  "isHandover": false,
                  "isServing": true,
                  "pci": null,
                  "arfcn": 1850,
                  "measId": 1,
                  "eventTag": "A3",
                  "rsrpIndex": 44,
                  "fieldAbbrev": "lte-rrc.measurementReport_element",
                  "summary": "MeasurementReport"
                },
                {
                  "frameNumber": 15,
                  "relTimeSec": 1.80,
                  "rat": "LTE",
                  "eventType": "RRCReconfiguration",
                  "isHandover": true,
                  "isServing": true,
                  "pci": 302,
                  "arfcn": 1850,
                  "fieldAbbrev": "lte-rrc.mobilityControlInfo_element",
                  "summary": "RRCConnectionReconfiguration"
                },
                {
                  "frameNumber": 30,
                  "relTimeSec": 5.0,
                  "rat": "NR",
                  "eventType": "RRCRelease",
                  "isHandover": false,
                  "isServing": true,
                  "fieldAbbrev": "nr-rrc.rrcRelease_element",
                  "summary": "RRCRelease"
                }
              ]
            }
            """.trimIndent()
        )

        val report = repository.decodeCellularRrcReport(raw)
        assertEquals(42, report.totalRrcFrames)
        assertTrue(report.samplesTruncated)
        assertFalse(report.eventsTruncated)
        assertTrue(report.hasMeasurements)
        // 第 4 条样本 rsrpIndex=255 越界且无其他有效指标，应被拒绝而非捏造
        assertEquals(3, report.samples.size)

        val lteServing = report.samples[0]
        assertEquals(CellularRat.LTE, lteServing.rat)
        assertTrue(lteServing.isServing)
        assertNull(lteServing.pci)
        assertEquals(1850, lteServing.arfcn)
        assertEquals(44, lteServing.rsrpIndex)
        assertEquals(-97.0, lteServing.rsrpDbm!!, 0.001)
        assertEquals(-10.0, lteServing.rsrqDb!!, 0.001)
        assertEquals(4.0, lteServing.sinrDb!!, 0.001)

        val lteNeigh = report.samples[1]
        assertFalse(lteNeigh.isServing)
        assertEquals(302, lteNeigh.pci)
        assertEquals(-91.0, lteNeigh.rsrpDbm!!, 0.001)
        assertNull(lteNeigh.rsrqDb)
        assertNull(lteNeigh.sinrDb)

        val nrServing = report.samples[2]
        assertEquals(CellularRat.NR, nrServing.rat)
        assertEquals(501, nrServing.pci)
        assertEquals(633984, nrServing.arfcn)
        assertEquals(-92.0, nrServing.rsrpDbm!!, 0.001)
        assertEquals(-5.0, nrServing.rsrqDb!!, 0.001)
        assertEquals(10.0, nrServing.sinrDb!!, 0.001)

        assertEquals(3, report.events.size)
        val meas = report.events[0]
        assertEquals(RrcMobilityEventType.MeasurementReport, meas.eventType)
        assertEquals(1, meas.measId)
        assertEquals("A3", meas.eventTag)
        assertEquals(-97.0, meas.rsrpDbm!!, 0.001)

        val ho = report.events[1]
        assertEquals(RrcMobilityEventType.RRCReconfiguration, ho.eventType)
        assertTrue(ho.isHandover)
        assertEquals(302, ho.pci)
        assertEquals(1850, ho.arfcn)

        val rel = report.events[2]
        assertEquals(RrcMobilityEventType.RRCRelease, rel.eventType)
        assertFalse(rel.isHandover)
    }

    @Test
    fun decodeCellularRrcReportHandlesEmptyMeasurementsAndFailures() {
        val eventsOnly = repository.decodeCellularRrcReport(
            JSONObject(
                """
                {
                  "totalRrcFrames": 3,
                  "samples": [],
                  "events": [
                    {
                      "frameNumber": 2,
                      "relTimeSec": 0.1,
                      "rat": "NR",
                      "eventType": "RRCSetup",
                      "isHandover": false,
                      "isServing": true,
                      "fieldAbbrev": "nr-rrc.rrcSetup_element",
                      "summary": "RRCSetup"
                    }
                  ],
                  "samplesTruncated": false,
                  "eventsTruncated": false
                }
                """.trimIndent()
            )
        )
        assertEquals(3, eventsOnly.totalRrcFrames)
        assertFalse(eventsOnly.hasMeasurements)
        assertTrue(eventsOnly.hasAnyData)
        assertEquals(1, eventsOnly.events.size)
        assertNotNull(eventsOnly.events.first())

        val empty = repository.decodeCellularRrcReport(JSONObject("""{}"""))
        assertEquals(0, empty.totalRrcFrames)
        assertFalse(empty.hasMeasurements)
        assertFalse(empty.hasAnyData)

        assertThrows(NativeOperationCancelledException::class.java) {
            repository.decodeCellularRrcReport(JSONObject("""{"cancelled": true}"""))
        }
        assertThrows(IllegalStateException::class.java) {
            repository.decodeCellularRrcReport(JSONObject("""{"error": "No capture is open."}"""))
        }
    }
}
