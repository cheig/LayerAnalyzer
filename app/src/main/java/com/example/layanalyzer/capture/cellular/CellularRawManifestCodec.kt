package com.example.layanalyzer.capture.cellular

import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener

internal object CellularRawManifestCodec {
    private fun obj(vararg values: Pair<String, Any?>) = JSONObject().apply {
        values.forEach { (key, value) -> put(key, value ?: JSONObject.NULL) }
    }
    private fun array(values: Collection<*>) = JSONArray(values)
    private val countKeys = listOf("targetReceived", "oversize", "contentionDropped", "queueRecordDropped", "queueByteDropped",
        "enqueued", "emitted", "writeFailed", "cancelledQueued")
    private val limits = obj("callbackBytes" to 65535, "queueRecords" to 128, "queueBytes" to 4194304,
        "segmentBytes" to CellularRawLimits.SEGMENT, "sessionBytes" to CellularRawLimits.SESSION,
        "historyBytes" to CellularRawLimits.HISTORY, "durationSeconds" to 1800)

    fun encode(m: CellularRawManifest): String {
        val v4 = m.schemaVersion == 4
        rawRequire(m.schemaVersion in 3..4)
        validate(m)
        val selected = array(m.selectedItems.map { it.id })
        val conversion = m.conversion
        val cellular = obj(
            "representation" to "raw_modem_signaling", "sensitivity" to "sensitive_full_content", "archiveVersion" to 1,
            "backend" to if (m.backend == 1) "vendor_dci" else "fake", "selectedItems" to selected,
            "subscriptionResults" to if (v4) m.sourceResults?.let { results -> array(results.map { result ->
                obj("numericSourceId" to result.numericSourceId, "subscriptionId" to result.subscriptionId,
                    "code" to result.code, "status" to RAW_SUBSCRIPTION_NAMES[result.status], "result" to result.result)
            }) } else m.subscriptionResults?.let { results -> array(results.map { result ->
                obj("code" to result.code, "status" to RAW_SUBSCRIPTION_NAMES[result.status], "result" to result.result)
            }) },
            "consent" to if (!v4) obj("version" to "full_content_v1", "selectedItems" to selected)
                else obj("version" to "full_content_v2",
                    "selectedSubscriptions" to array(m.subscriptionSnapshot.filter { it.selected }.map { it.subscriptionId }),
                    "requestedSubscriptions" to array(m.subscriptionSnapshot.map { it.subscriptionId })),
            "clock" to obj("source" to "wall_start_plus_boottime_receive", "wallStartMillis" to m.clock.wallStartMillis,
                "boottimeStartNanos" to m.clock.boottimeStartNanos), "limits" to limits,
            "rawSegments" to array(m.rawSegments.map { segment -> obj("file" to segment.file, "segmentIndex" to segment.segmentIndex,
                "firstRecordId" to segment.firstRecordId, "lastRecordId" to segment.lastRecordId, "recordCount" to segment.recordCount,
                "lengthBytes" to segment.lengthBytes, "committedLengthBytes" to segment.committedLengthBytes,
                "sha256" to segment.sha256, "state" to segment.state) }),
            "decodedArtifacts" to array(m.decodedArtifacts.map { artifact -> obj("id" to artifact.id,
                "representation" to artifact.representation, "linkType" to artifact.linkType, "snaplen" to artifact.snaplen,
                "segments" to array(artifact.segments.map { segment -> obj("file" to segment.file,
                    "firstGlobalFrame" to segment.firstGlobalFrame, "frameCount" to segment.frameCount,
                    "lengthBytes" to segment.lengthBytes, "sha256" to segment.sha256) })) }),
            "conversion" to obj("state" to conversion.state, "parserVersion" to conversion.parserVersion,
                "inputRecordCount" to conversion.inputRecordCount, "processedRecords" to conversion.processedRecords,
                "convertedRecords" to conversion.convertedRecords, "pduCount" to conversion.pduCount,
                "frameCount" to conversion.frameCount).apply {
                    if (v4) {
                        put("subrecordCount", conversion.subrecordCount)
                        put("structuredRecordCount", conversion.structuredRecordCount)
                    }
                },
            "conversionIndex" to m.conversionIndex?.let { index -> obj("file" to index.file, "lengthBytes" to index.lengthBytes,
                "sha256" to index.sha256, "format" to index.format) },
            "counters" to obj("helperFinal" to m.helperFinal?.let { helper -> obj("callbacks" to helper.callbacks,
                "unassignable" to helper.unassignable, "excluded" to helper.excluded,
                "lastAssignedRecordId" to helper.lastAssignedRecordId, "lastEmittedRecordId" to helper.lastEmittedRecordId,
                "queuePeakRecords" to helper.queuePeakRecords, "queuePeakBytes" to helper.queuePeakBytes,
                "byCode" to array(helper.byCode.map { row -> obj("code" to row.code).apply {
                    countKeys.zip(row.values()).forEach { (key, value) -> put(key, value) }
                } })) }, "app" to m.app?.let { app -> obj("received" to app.received, "archived" to app.archived,
                "storageFailed" to app.storageFailed, "uncommitted" to app.uncommitted) }),
            "stopReason" to m.stopReason,
            "cleanup" to obj("unsubscribe" to RAW_CLEANUP_NAMES[m.cleanup.unsubscribe.ordinal],
                "release" to RAW_CLEANUP_NAMES[m.cleanup.release.ordinal], "deinit" to RAW_CLEANUP_NAMES[m.cleanup.deinit.ordinal],
                "helperExited" to m.cleanup.helperExited),
            "rawComplete" to m.rawComplete, "conversionComplete" to m.conversionComplete,
            "undecodedRecords" to m.undecodedRecords,
            "missingRanges" to obj("ranges" to array(m.missingRanges.ranges.map(::array)),
                "rangeCount" to m.missingRanges.rangeCount, "truncated" to m.missingRanges.truncated,
                "tailKnown" to m.missingRanges.tailKnown)
        ).apply {
            if (v4) {
                put("catalogVersion", m.catalogVersion)
                put("catalogSha256", m.catalogSha256)
                put("ipcVersion", m.ipcVersion)
                put("parserVersions", JSONObject(m.parserVersions))
                put("reassemblyPolicy", m.reassemblyPolicy)
                put("structuredArtifacts", array(m.structuredArtifacts.map { artifact -> obj(
                    "file" to artifact.file, "entryCount" to artifact.entryCount,
                    "lengthBytes" to artifact.lengthBytes, "sha256" to artifact.sha256
                ) }))
                put("requestedSubscriptions", array(m.subscriptionSnapshot.map { source -> obj(
                    "numericSourceId" to source.numericSourceId, "subscriptionId" to source.subscriptionId, "code" to source.code
                ) }))
                put("subscriptionSnapshot", array(m.subscriptionSnapshot.map { source -> obj(
                    "subscriptionId" to source.subscriptionId, "numericSourceId" to source.numericSourceId,
                    "name" to source.name, "backend" to source.backend, "code" to source.code,
                    "equipmentGroup" to source.equipmentGroup, "rat" to source.rat, "layer" to source.layer,
                    "contentKinds" to array(source.contentKinds), "direction" to source.direction, "parserId" to source.parserId,
                    "catalogued" to source.catalogued, "sourceResolved" to source.sourceResolved,
                    "requestable" to source.requestable, "parserState" to source.parserState,
                    "evidenceState" to source.evidenceState, "rateClass" to source.rateClass,
                    "dependencies" to array(source.dependencies), "layouts" to array(source.layouts),
                    "researchTasks" to array(source.researchTasks), "selected" to source.selected
                ) }))
                put("device", obj("osBuild" to m.device.osBuild, "firmware" to m.device.firmware,
                    "baseband" to m.device.baseband, "rat" to m.device.rat, "source" to m.device.source))
            }
        }
        val text = obj("schemaVersion" to m.schemaVersion, "captureId" to m.captureId,
            "captureMode" to "cellular_signaling", "packetVantage" to "modem_diag",
            "finalized" to m.finalized, "finalizedAtMillis" to m.finalizedAtMillis,
            "complete" to m.complete, "interrupted" to m.interrupted, "cellular" to cellular).toString()
        decode(m.captureId, text)
        return text
    }

    fun decode(id: String, text: String): CellularRawManifest = try {
        rawRequire(text.toByteArray(Charsets.UTF_8).size in 1..CellularRawLimits.MANIFEST)
        val root = StrictRawJson(text).read() as? JSONObject ?: throw RawArchiveException(RawFailure.InvalidFormat)
        root.shape("schemaVersion captureId captureMode packetVantage finalized finalizedAtMillis complete interrupted cellular")
        val schemaVersion = root.number("schemaVersion").also {
            rawRequire(it in 3..4, RawFailure.UnsupportedVersion)
        }.toInt()
        val v4 = schemaVersion == 4
        rawRequire(RAW_CAPTURE_ID.matches(id) && root.string("captureId") == id, RawFailure.Binding)
        rawRequire(root.string("captureMode") == "cellular_signaling" && root.string("packetVantage") == "modem_diag")
        val v3Keys = "representation sensitivity archiveVersion backend selectedItems subscriptionResults consent clock limits rawSegments decodedArtifacts conversion conversionIndex counters stopReason cleanup rawComplete conversionComplete undecodedRecords missingRanges"
        val v4Keys = "$v3Keys catalogVersion catalogSha256 ipcVersion requestedSubscriptions subscriptionSnapshot device parserVersions reassemblyPolicy structuredArtifacts"
        val c = root.getJSONObject("cellular").shape(if (v4) v4Keys else v3Keys)
        rawRequire(c.string("representation") == "raw_modem_signaling" && c.string("sensitivity") == "sensitive_full_content" && c.number("archiveVersion") == 1L)
        val backend = when (c.string("backend")) { "vendor_dci" -> 1; "fake" -> 2; else -> throw RawArchiveException(RawFailure.InvalidFormat) }
        val ids = c.getJSONArray("selectedItems").elements().map { it as? String ?: throw RawArchiveException(RawFailure.InvalidFormat) }
        val selected = CellularFullItem.entries.filter { it.id in ids }
        val subscriptionSnapshot = if (!v4) emptyList() else c.getJSONArray("subscriptionSnapshot").elements().map { value ->
            val s = value as JSONObject
            s.shape("subscriptionId numericSourceId name backend code equipmentGroup rat layer contentKinds direction parserId catalogued sourceResolved requestable parserState evidenceState rateClass dependencies layouts researchTasks selected")
            RawSubscriptionSnapshot(s.string("subscriptionId"), s.int("numericSourceId"), s.string("name"), s.string("backend"),
                s.int("code"), s.int("equipmentGroup"), s.string("rat"), s.string("layer"),
                s.getJSONArray("contentKinds").elements().map { it as? String ?: throw RawArchiveException(RawFailure.InvalidFormat) },
                s.string("direction"), s.string("parserId"), s.bool("catalogued"), s.bool("sourceResolved"),
                s.bool("requestable"), s.string("parserState"), s.string("evidenceState"), s.string("rateClass"),
                s.getJSONArray("dependencies").elements().map { it as? String ?: throw RawArchiveException(RawFailure.InvalidFormat) },
                s.getJSONArray("layouts").elements().map { it as? String ?: throw RawArchiveException(RawFailure.InvalidFormat) },
                s.getJSONArray("researchTasks").elements().map { it as? String ?: throw RawArchiveException(RawFailure.InvalidFormat) },
                s.bool("selected"))
        }
        if (!v4) {
            rawRequire(ids.isNotEmpty() && selected.map { it.id } == ids)
            val consent = c.getJSONObject("consent").shape("version selectedItems")
            rawRequire(consent.string("version") == "full_content_v1" && consent.getJSONArray("selectedItems").elements() == ids)
        } else {
            rawRequire(ids.isEmpty() && selected.isEmpty())
            val requested = c.getJSONArray("requestedSubscriptions").elements()
            rawRequire(requested.size == subscriptionSnapshot.size)
            requested.zip(subscriptionSnapshot).forEach { (entry, source) ->
                val r = (entry as JSONObject).shape("numericSourceId subscriptionId code")
                rawRequire(r.int("numericSourceId") == source.numericSourceId &&
                    r.string("subscriptionId") == source.subscriptionId && r.int("code") == source.code)
            }
            val consent = c.getJSONObject("consent").shape("version selectedSubscriptions requestedSubscriptions")
            rawRequire(consent.string("version") == "full_content_v2")
            rawRequire(consent.getJSONArray("requestedSubscriptions").elements() == subscriptionSnapshot.map { it.subscriptionId })
            rawRequire(consent.getJSONArray("selectedSubscriptions").elements() == subscriptionSnapshot.filter { it.selected }.map { it.subscriptionId })
        }
        val clock = c.getJSONObject("clock").shape("source wallStartMillis boottimeStartNanos")
        rawRequire(clock.string("source") == "wall_start_plus_boottime_receive")
        val cap = (c.nullable("subscriptionResults") as JSONArray?)?.elements()?.map { item ->
            (item as JSONObject).shape(if (v4) "numericSourceId subscriptionId code status result" else "code status result")
        }
        val legacyResults = cap?.map { s ->
            val status = RAW_SUBSCRIPTION_NAMES.indexOf(s.string("status"))
            val result = s.number("result", signed = true)
            rawRequire(status >= 0 && result in Int.MIN_VALUE..Int.MAX_VALUE)
            rawRequire(when (status) { 0 -> result == 0L; 1 -> result == 1001L; else -> result != 1001L })
            FullSubscription(s.int("code"), status, result.toInt())
        }
        val sourceResults = if (v4) cap?.zip(requireNotNull(legacyResults))?.map { (s, result) ->
            RawSourceSubscriptionResult(s.int("numericSourceId"), s.string("subscriptionId"),
                result.code, result.status, result.result)
        } else null
        if (!v4) rawRequire(legacyResults == null || legacyResults.map { it.code } == selected.flatMap { it.codes })
        val l = c.getJSONObject("limits").shape(limits.keys().asSequence().joinToString(" "))
        limits.keys().forEach { rawRequire(l.number(it) == (limits.get(it) as Number).toLong()) }
        val raw = c.getJSONArray("rawSegments").elements().map { item ->
            val s = (item as JSONObject).shape("file segmentIndex firstRecordId lastRecordId recordCount lengthBytes committedLengthBytes sha256 state")
            RawSegment(s.string("file"), s.int("segmentIndex"), s.nullNumber("firstRecordId"), s.nullNumber("lastRecordId"),
                s.number("recordCount"), s.number("lengthBytes"), s.number("committedLengthBytes"), s.nullString("sha256"), s.string("state"))
        }
        val decoded = c.getJSONArray("decodedArtifacts").elements().map { item ->
            val a = (item as JSONObject).shape("id representation linkType snaplen segments")
            RawDecodedArtifact(a.string("id"), a.string("representation"), a.int("linkType"), a.int("snaplen"),
                a.getJSONArray("segments").elements().map { element ->
                    val s = (element as JSONObject).shape("file firstGlobalFrame frameCount lengthBytes sha256")
                    RawDecodedSegment(s.string("file"), s.number("firstGlobalFrame"), s.number("frameCount"), s.number("lengthBytes"), s.string("sha256"))
                })
        }
        val convKeys = "state parserVersion inputRecordCount processedRecords convertedRecords pduCount frameCount" +
            if (v4) " subrecordCount structuredRecordCount" else ""
        val conv = c.getJSONObject("conversion").shape(convKeys)
        val conversion = RawConversion(conv.string("state"), conv.nullString("parserVersion"), conv.number("inputRecordCount"),
            conv.number("processedRecords"), conv.number("convertedRecords"), conv.number("pduCount"), conv.number("frameCount"),
            if (v4) conv.number("subrecordCount") else 0, if (v4) conv.number("structuredRecordCount") else 0)
        val index = c.nullable("conversionIndex")?.let { value ->
            val i = (value as JSONObject).shape("file lengthBytes sha256 format")
            val format = i.string("format")
            rawRequire(format == RAW_INDEX_V1 || (v4 && format == RAW_INDEX_V2))
            RawConversionIndex(i.string("file"), i.number("lengthBytes"), i.string("sha256"), format)
        }
        val counters = c.getJSONObject("counters").shape("helperFinal app")
        val helper = counters.nullable("helperFinal")?.let { value ->
            val h = (value as JSONObject).shape("callbacks unassignable excluded lastAssignedRecordId lastEmittedRecordId queuePeakRecords queuePeakBytes byCode")
            FullCounters(h.number("callbacks"), h.number("unassignable"), h.number("excluded"), h.number("lastAssignedRecordId"),
                h.number("lastEmittedRecordId"), h.number("queuePeakRecords"), h.number("queuePeakBytes"),
                h.getJSONArray("byCode").elements().map { item ->
                    val r = (item as JSONObject).shape((listOf("code") + countKeys).joinToString(" "))
                    val v = countKeys.map { r.number(it) }
                    FullCodeCounters(r.int("code"), v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8])
                })
        }
        val app = counters.nullable("app")?.let { value ->
            val a = (value as JSONObject).shape("received archived storageFailed uncommitted")
            RawAppCounters(a.number("received"), a.number("archived"), a.number("storageFailed"), a.number("uncommitted"))
        }
        val cleanup = c.getJSONObject("cleanup").shape("unsubscribe release deinit helperExited")
        fun clean(key: String): FullCleanup {
            val n = RAW_CLEANUP_NAMES.indexOf(cleanup.string(key)); rawRequire(n >= 0)
            return FullCleanup.entries[n]
        }
        val gaps = c.getJSONObject("missingRanges").shape("ranges rangeCount truncated tailKnown")
        val ranges = gaps.getJSONArray("ranges").elements().map { value ->
            val values = (value as JSONArray).elements(); rawRequire(values.size == 2)
            values.map { v -> (v as? Long)?.also { rawRequire(it > 0) } ?: throw RawArchiveException(RawFailure.InvalidFormat) }
        }
        val device = if (!v4) RawDeviceMetadata() else c.getJSONObject("device").let { value ->
            value.shape("osBuild firmware baseband rat source")
            RawDeviceMetadata(value.string("osBuild"), value.string("firmware"), value.string("baseband"),
                value.string("rat"), value.string("source"))
        }
        val m = CellularRawManifest(id, backend, selected, RawClock(clock.number("wallStartMillis"), clock.number("boottimeStartNanos")),
            root.bool("finalized"), root.number("finalizedAtMillis"), root.bool("interrupted"), legacyResults, raw, decoded, conversion, index,
            helper, app, c.nullString("stopReason"), RawCleanup(clean("unsubscribe"), clean("release"), clean("deinit"), cleanup.nullBool("helperExited")),
            c.nullBool("rawComplete"), c.number("undecodedRecords"), RawMissingRanges(ranges, gaps.number("rangeCount"), gaps.bool("truncated"), gaps.bool("tailKnown")),
            schemaVersion, if (v4) c.number("catalogVersion") else null, if (v4) c.string("catalogSha256") else null,
            if (v4) c.int("ipcVersion") else null, subscriptionSnapshot, sourceResults, device,
            parserVersions = if (v4) c.getJSONObject("parserVersions").let { values ->
                values.keys().asSequence().associateWith { values.string(it) }
            } else emptyMap(),
            reassemblyPolicy = if (v4) c.string("reassemblyPolicy") else "disabled",
            structuredArtifacts = if (v4) c.getJSONArray("structuredArtifacts").elements().map { value ->
                val artifact = (value as JSONObject).shape("file entryCount lengthBytes sha256")
                RawStructuredArtifact(artifact.string("file"), artifact.number("entryCount"),
                    artifact.number("lengthBytes"), artifact.string("sha256"))
            } else emptyList())
        validate(m)
        rawRequire(root.bool("complete") == m.complete && c.bool("conversionComplete") == m.conversionComplete)
        m
    } catch (e: RawArchiveException) { throw e }
      catch (_: Exception) { throw RawArchiveException(RawFailure.InvalidFormat) }

    private fun validate(m: CellularRawManifest) {
        rawRequire(m.schemaVersion in 3..4 && m.backend in 1..2)
        if (m.schemaVersion == 3) {
            rawRequire(m.selectedItems.isNotEmpty() && m.subscriptionSnapshot.isEmpty() && m.sourceResults == null &&
                m.parserVersions.isEmpty() && m.structuredArtifacts.isEmpty() && m.reassemblyPolicy == "disabled")
        } else {
            rawRequire(m.selectedItems.isEmpty() && m.catalogVersion?.let { it in 1..0xffffffffL } == true &&
                m.catalogSha256?.matches(RAW_HASH) == true && m.ipcVersion == 5)
            rawRequire(m.subscriptionSnapshot.isNotEmpty() && m.subscriptionSnapshot.size <= 256)
            val snapshot = m.subscriptionSnapshot
            rawRequire(snapshot.any { it.selected } && snapshot.map { it.subscriptionId }.distinct().size == snapshot.size &&
                snapshot.zipWithNext().all { (a, b) -> a.numericSourceId < b.numericSourceId } &&
                snapshot.map { it.code }.distinct().size == snapshot.size)
            val byId = snapshot.associateBy { it.subscriptionId }
            snapshot.forEach { source ->
                rawRequire(source.subscriptionId.matches(Regex("[a-z0-9][a-z0-9._-]{0,127}")) &&
                    source.numericSourceId in 1..65535 && source.code in 1..65535 &&
                    source.equipmentGroup == source.code ushr 12 && source.name.isNotBlank() && source.name.length <= 160 &&
                    source.backend.isNotBlank() && source.backend.length <= 64 && source.rat.isNotBlank() && source.rat.length <= 32 &&
                    source.layer.isNotBlank() && source.layer.length <= 64 && source.direction.isNotBlank() && source.direction.length <= 64 &&
                    source.parserId.length <= 128 && source.contentKinds.isNotEmpty() && source.contentKinds.distinct().size == source.contentKinds.size &&
                    source.dependencies.distinct().size == source.dependencies.size && source.dependencies.all { it in byId } &&
                    listOf(source.parserState, source.evidenceState, source.rateClass).all { it.matches(Regex("[a-z0-9_-]{1,64}")) } &&
                    listOf(source.layouts, source.researchTasks).all { list -> list.distinct().size == list.size && list.all { it.matches(Regex("[a-zA-Z0-9_.:-]{1,128}")) } })
            }
            rawRequire(m.sourceResults == null || (m.subscriptionResults != null &&
                m.sourceResults.map { it.numericSourceId } == snapshot.map { it.numericSourceId } &&
                m.sourceResults.map { it.subscriptionId } == snapshot.map { it.subscriptionId } &&
                m.sourceResults.map { it.code } == snapshot.map { it.code } &&
                m.sourceResults.map { FullSubscription(it.code, it.status, it.result) } == m.subscriptionResults))
            m.sourceResults.orEmpty().forEach { result ->
                rawRequire(result.status in 0..2 && result.result.let { when (result.status) {
                    0 -> it == 0; 1 -> it == 1001; else -> it != 1001
                } })
            }
            listOf(m.device.osBuild, m.device.firmware, m.device.baseband, m.device.rat, m.device.source).forEach {
                rawRequire(it.isNotBlank() && it.length <= 128 && it.all { c -> c >= ' ' })
            }
            rawRequire(m.parserVersions.size <= 256 && m.parserVersions.all { (id, version) ->
                id.matches(Regex("[a-zA-Z0-9_.:-]{1,128}")) && version.matches(Regex("[!-~]{1,64}"))
            } && m.reassemblyPolicy.matches(Regex("[a-z0-9_.-]{1,64}")))
        }
        rawRequire(if (m.finalized) m.finalizedAtMillis > 0 && m.stopReason != null else m.finalizedAtMillis == 0L)
        rawRequire(m.stopReason == null || m.stopReason in RAW_STOP_REASONS)
        val names = mutableSetOf<String>()
        var lastId = 0L
        m.rawSegments.forEachIndexed { i, s ->
            rawRequire(s.segmentIndex == i + 1 && s.state in setOf("writing", "closed", "recovered"))
            val writing = s.state == "writing"
            val expected = "raw-${s.segmentIndex.toString().padStart(4, '0')}.lacd" + if (writing) ".partial" else ""
            rawRequire(s.file == expected && names.add(s.file) && (!writing || !m.finalized && i == m.rawSegments.lastIndex))
            rawRequire(s.committedLengthBytes in 64..CellularRawLimits.SEGMENT && s.lengthBytes in s.committedLengthBytes..CellularRawLimits.SEGMENT)
            rawRequire(s.recordCount <= (s.committedLengthBytes - 64) / 40)
            if (s.recordCount == 0L) rawRequire(s.firstRecordId == null && s.lastRecordId == null && s.committedLengthBytes == 64L)
            else {
                rawRequire(s.firstRecordId != null && s.lastRecordId != null)
                val first = s.firstRecordId!!; val last = s.lastRecordId!!
                rawRequire(first > lastId && last >= first && s.recordCount <= last - first + 1)
                lastId = last
            }
            rawRequire(if (writing) s.sha256 == null else s.sha256?.matches(RAW_HASH) == true && s.lengthBytes == s.committedLengthBytes)
        }
        rawRequire(m.rawSegments.isEmpty() || m.activeCodes.isNotEmpty())
        val ids = mutableSetOf<String>()
        var totalFrames = 0L
        m.decodedArtifacts.forEach { a ->
            rawRequire(a.id.matches(Regex("decoded-[0-9]{4}")) && a.id != "decoded-0000" && ids.add(a.id) && a.segments.isNotEmpty())
            rawRequire(a.snaplen in 1..2097152 && (a.linkType == 101 && a.representation == "synthetic_ipv4_udp_gsmtap" ||
                a.linkType == 252 && a.representation == "upper_pdu"))
            var frame = 1L
            a.segments.forEachIndexed { i, s ->
                rawRequire(s.file == "${a.id}-${(i + 1).toString().padStart(4, '0')}.pcap" && names.add(s.file) &&
                    s.firstGlobalFrame == frame && s.frameCount > 0 && s.lengthBytes in 40..CellularRawLimits.SESSION && s.sha256.matches(RAW_HASH))
                rawRequire(s.frameCount <= (s.lengthBytes - 24) / 16)
                frame = Math.addExact(frame, s.frameCount)
                totalFrames = Math.addExact(totalFrames, s.frameCount)
            }
        }
        m.conversionIndex?.let { i -> rawRequire(i.file.matches(Regex("record-frame-index-[0-9]{4}\\.jsonl")) &&
            i.file != "record-frame-index-0000.jsonl" && names.add(i.file) && i.lengthBytes in 1..CellularRawLimits.SESSION &&
            i.sha256.matches(RAW_HASH) && (i.format == RAW_INDEX_V1 ||
                (m.schemaVersion == 4 && i.format == RAW_INDEX_V2))) }
        m.structuredArtifacts.forEach { artifact ->
            rawRequire(artifact.file.matches(Regex("structured-[0-9]{4}\\.jsonl(?:\\.gz)?")) &&
                !artifact.file.startsWith("structured-0000.") && names.add(artifact.file) &&
                artifact.lengthBytes in 1..CellularRawLimits.SESSION && artifact.entryCount in 1..m.conversion.subrecordCount &&
                artifact.sha256.matches(RAW_HASH) && m.conversionIndex?.format == RAW_INDEX_V2)
        }
        rawRequire(names.size <= CellularRawLimits.REFERENCES)
        val bytes = m.rawSegments.sumOf { it.lengthBytes } + m.decodedArtifacts.sumOf { a -> a.segments.sumOf { it.lengthBytes } } +
            (m.conversionIndex?.lengthBytes ?: 0) + m.structuredArtifacts.sumOf { it.lengthBytes }
        rawRequire(bytes <= CellularRawLimits.SESSION - CellularRawLimits.RESERVE)
        m.app?.let { a ->
            reconcile(a.received, listOf(a.archived, a.storageFailed, a.uncommitted)); rawRequire(a.archived == m.archived)
        }
        m.helperFinal?.let { h ->
            rawRequire(m.finalized && m.cleanup.helperExited == true && m.stopReason in RAW_STOP_REASONS.take(13) &&
                m.stopReason !in setOf("clock_error", "counter_overflow"))
            rawRequire(h.byCode.map { it.code } == m.subscriptionResults.orEmpty().map { it.code })
            rawRequire(h.queuePeakRecords <= 128 && h.queuePeakBytes <= 4194304 && h.lastEmittedRecordId <= h.lastAssignedRecordId && lastId <= h.lastEmittedRecordId)
            reconcile(h.callbacks, listOf(h.unassignable, h.excluded) + h.byCode.map { it.targetReceived })
            reconcile(h.lastAssignedRecordId, h.byCode.flatMap { listOf(it.queueRecordDropped, it.queueByteDropped, it.enqueued) })
            h.byCode.forEach { r ->
                reconcile(r.targetReceived, listOf(r.oversize, r.contentionDropped, r.queueRecordDropped, r.queueByteDropped, r.enqueued))
                reconcile(r.enqueued, listOf(r.emitted, r.writeFailed, r.cancelledQueued))
                if (r.code !in m.activeCodes) rawRequire(r.values().all { it == 0L })
            }
            m.app?.let { reconcile(it.received, h.byCode.map { r -> r.emitted }) }
            if (m.subscriptionResults == null) rawRequire(h.callbacks == 0L && h.lastAssignedRecordId == 0L && h.lastEmittedRecordId == 0L && h.queuePeakRecords == 0L && h.queuePeakBytes == 0L)
        }
        if (m.activeCodes.isNotEmpty() && m.helperFinal != null) rawRequire(listOf(m.cleanup.unsubscribe, m.cleanup.release, m.cleanup.deinit).none { it == FullCleanup.NotNeeded })
        val gaps = m.missingRanges
        rawRequire(gaps.ranges.size == minOf(gaps.rangeCount, 256).toInt() && gaps.truncated == (gaps.rangeCount > 256) && gaps.tailKnown == (m.helperFinal != null))
        var previous = 0L
        gaps.ranges.forEach { r ->
            rawRequire(r[0] > previous && r[1] >= r[0] && (previous == 0L || r[0] - previous > 1))
            rawRequire(r[1] <= (m.helperFinal?.lastAssignedRecordId ?: lastId))
            previous = r[1]
        }
        rawRequire(m.rawComplete != true || m.completeness() == true)
        if (m.rawComplete == null) rawRequire(m.completeness() != false)
        if (m.finalized && (!m.cleanup.confirmed || m.helperFinal == null || m.stopReason !in setOf("user_stop", "time_limit"))) rawRequire(m.interrupted)
        val c = m.conversion
        rawRequire(c.state in setOf("not_started", "running", "complete", "cancelled", "failed") && c.inputRecordCount == m.archived)
        rawRequire(c.processedRecords <= c.inputRecordCount && c.convertedRecords <= c.processedRecords &&
            m.undecodedRecords == c.processedRecords - c.convertedRecords && c.frameCount == totalFrames &&
            c.subrecordCount >= 0 && c.structuredRecordCount in 0..c.processedRecords &&
            (m.conversionIndex?.format == RAW_INDEX_V2 || (c.subrecordCount == 0L && c.structuredRecordCount == 0L)))
        if (c.state == "not_started") rawRequire(c.parserVersion == null && c.processedRecords == 0L && c.pduCount == 0L && c.frameCount == 0L && m.conversionIndex == null)
        else rawRequire(c.parserVersion?.matches(Regex("[!-~]{1,64}")) == true)
        if (c.state == "complete") rawRequire(m.finalized && c.processedRecords == m.archived && m.conversionIndex != null)
        else rawRequire(m.decodedArtifacts.isEmpty() && m.conversionIndex == null && c.processedRecords == 0L && c.pduCount == 0L)
    }

    private fun reconcile(total: Long, parts: List<Long>) {
        var rest = total
        for (n in parts) { rawRequire(n in 0..rest); rest -= n }
        rawRequire(rest == 0L)
    }
    private fun JSONObject.shape(keys: String): JSONObject = also { rawRequire(it.keys().asSequence().toSet() == keys.split(' ').toSet()) }
    private fun JSONObject.nullable(key: String): Any? = get(key).takeUnless { it == JSONObject.NULL }
    private fun JSONObject.string(key: String) = get(key) as? String ?: throw RawArchiveException(RawFailure.InvalidFormat)
    private fun JSONObject.nullString(key: String) = nullable(key)?.let { it as? String ?: throw RawArchiveException(RawFailure.InvalidFormat) }
    private fun JSONObject.number(key: String, signed: Boolean = false) = (get(key) as? Long)?.also {
        rawRequire(signed || it >= 0)
    } ?: throw RawArchiveException(RawFailure.InvalidFormat)
    private fun JSONObject.nullNumber(key: String) = nullable(key)?.let { number(key) }
    private fun JSONObject.int(key: String) = number(key).also { rawRequire(it <= Int.MAX_VALUE) }.toInt()
    private fun JSONObject.bool(key: String) = get(key) as? Boolean ?: throw RawArchiveException(RawFailure.InvalidFormat)
    private fun JSONObject.nullBool(key: String) = nullable(key)?.let { bool(key) }
    private fun JSONArray.elements() = (0 until length()).map { get(it) }
}

// Android's JSONTokener accepts duplicate keys and non-JSON number syntax.
internal class StrictRawJson(private val text: String) {
    private var pos = 0
    fun read(): Any {
        val result = value(0); space(); rawRequire(pos == text.length)
        return result
    }
    private fun space() { while (pos < text.length && text[pos] in " \t\r\n") pos++ }
    private fun take(char: Char): Boolean { space(); return if (pos < text.length && text[pos] == char) { pos++; true } else false }
    private fun value(depth: Int): Any {
        rawRequire(depth <= 16); space(); rawRequire(pos < text.length)
        return when (text[pos]) {
            '{' -> {
                pos++; val result = JSONObject(); val keys = mutableSetOf<String>()
                if (!take('}')) do {
                    space(); val key = string(); rawRequire(keys.add(key) && take(':'))
                    result.put(key, value(depth + 1))
                    if (take('}')) break
                    rawRequire(take(','))
                } while (true)
                result
            }
            '[' -> {
                pos++; val result = JSONArray()
                if (!take(']')) do {
                    rawRequire(result.length() < 32768); result.put(value(depth + 1))
                    if (take(']')) break
                    rawRequire(take(','))
                } while (true)
                result
            }
            '"' -> string()
            't' -> literal("true", true)
            'f' -> literal("false", false)
            'n' -> literal("null", JSONObject.NULL)
            else -> {
                val start = pos
                if (text[pos] == '-') pos++
                rawRequire(pos < text.length && text[pos] in '0'..'9')
                if (text[pos] == '0') pos++ else while (pos < text.length && text[pos] in '0'..'9') pos++
                text.substring(start, pos).toLongOrNull() ?: throw RawArchiveException(RawFailure.InvalidFormat)
            }
        }
    }
    private fun literal(word: String, result: Any): Any {
        rawRequire(text.startsWith(word, pos)); pos += word.length; return result
    }
    private fun string(): String {
        rawRequire(pos < text.length && text[pos] == '"'); val start = pos++
        while (pos < text.length) {
            val c = text[pos++]
            if (c == '"') return JSONTokener(text.substring(start, pos)).nextValue() as String
            rawRequire(c >= ' ')
            if (c == '\\') {
                rawRequire(pos < text.length)
                val escape = text[pos++]
                rawRequire(escape in "\"\\/bfnrtu")
                if (escape == 'u') repeat(4) { rawRequire(pos < text.length && text[pos++] in "0123456789abcdefABCDEF") }
            }
        }
        throw RawArchiveException(RawFailure.InvalidFormat)
    }
}
