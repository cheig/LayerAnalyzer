package com.example.layanalyzer.ai.reference

import com.example.layanalyzer.model.FieldReferenceContext
import com.example.layanalyzer.model.FieldReferenceSource
import com.example.layanalyzer.model.NativeReferenceIdentity
import org.json.JSONArray
import org.json.JSONObject

internal fun FieldReferenceContext.learningRecord(): JSONObject = JSONObject()
    .put("abbreviation", fieldAbbreviation)
    .put("name", fieldName)
    .put("type", fieldType)
    .put("generated", generated)
    .put("protocol", protocolFamily)
    .put("path", JSONArray(protocolPath))
    .put("semanticParents", JSONArray(semanticParentPath))
    .put("ieLabels", JSONArray(parentIeLabels))
    .put("occurrence", occurrencePath)
    .put("source", sourceReference.learningRecord())
    .put("nativeVersion", nativeIdentity.version)
    .put("nativeBuildId", nativeIdentity.buildId)
    .put("messageType", messageType)
    .put("messageTypeField", messageTypeField)
    .put("epd", extendedProtocolDiscriminator)
    .put("iei", iei)
    .put("instance", instance)
    .put("blurb", fieldBlurb)
    .put("editionId", referenceEditionId)
    .put("release", release)

private fun FieldReferenceSource.learningRecord(): JSONObject = when (this) {
    is FieldReferenceSource.Frame -> JSONObject()
        .put("kind", "frame").put("frame", frame).put("analysis", analysisRevision)
        .put("dissection", dissectionGeneration)
    is FieldReferenceSource.Cellular -> JSONObject()
        .put("kind", "cellular").put("record", recordId).put("subrecord", subrecordIndex)
        .put("window", windowGeneration).put("pdu", pduIndex).put("attempt", decodeAttempt)
}

internal fun JSONObject.learningField(): FieldReferenceContext {
    val source = getJSONObject("source")
    val sourceReference = when (source.getString("kind")) {
        "frame" -> FieldReferenceSource.Frame(source.getLong("frame"), source.getLong("analysis"), source.getLong("dissection"))
        "cellular" -> FieldReferenceSource.Cellular(source.getLong("record"), source.getInt("subrecord"),
            source.getLong("window"), source.getInt("pdu"), source.getInt("attempt"))
        else -> error("Unknown learning field source")
    }
    return FieldReferenceContext(
        fieldAbbreviation = getString("abbreviation"),
        fieldName = learningString("name"),
        fieldType = learningString("type"),
        generated = getBoolean("generated"),
        protocolFamily = learningString("protocol"),
        protocolPath = getJSONArray("path").learningStrings(),
        semanticParentPath = getJSONArray("semanticParents").learningStrings(),
        parentIeLabels = getJSONArray("ieLabels").learningStrings(),
        occurrencePath = getString("occurrence"),
        sourceReference = sourceReference,
        nativeIdentity = NativeReferenceIdentity(learningString("nativeVersion"), learningString("nativeBuildId")),
        messageType = learningString("messageType"),
        messageTypeField = learningString("messageTypeField"),
        extendedProtocolDiscriminator = learningString("epd"),
        iei = learningString("iei"),
        instance = if (!isNull("instance")) getInt("instance") else null,
        fieldBlurb = learningString("blurb"),
        referenceEditionId = learningString("editionId"),
        release = if (!isNull("release")) getInt("release") else null
    )
}

internal fun JSONObject.learningString(name: String) = opt(name) as? String
internal fun JSONArray.learningStrings(): List<String> = List(length()) { getString(it) }
