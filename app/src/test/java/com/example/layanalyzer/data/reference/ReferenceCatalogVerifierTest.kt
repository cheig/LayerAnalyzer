package com.example.layanalyzer.data.reference

import java.io.File
import java.util.Base64
import org.junit.Assert.*
import org.junit.Test

class ReferenceCatalogVerifierTest {
    private val fixture: Map<String, Any?> = ReferenceJson.decode(
        listOf(File("../tools/protocol_reference/fixtures/s3_signing.json"), File("tools/protocol_reference/fixtures/s3_signing.json"))
            .first { it.isFile }.readBytes()
    ).objectValue()
    private val pins = fixture["trustedKeys"].objectValue().mapValues { ReferenceCatalogVerifier.decodePublicKey(it.value as String) }
    private val verifier = ReferenceCatalogVerifier(pins)
    private fun catalogs() = fixture["catalogs"].arrayValue(2).map { it.objectValue() }
    private fun bytes(value: Any?) = ReferenceJson.encode(value).toByteArray(Charsets.UTF_8)

    @Test fun sharedCanonicalBytesAndStrictJsonSubset() {
        fixture["canonicalCases"].arrayValue(100).forEach {
            val case = it.objectValue()
            assertArrayEquals(Base64.getDecoder().decode(case["utf8Base64"] as String), bytes(case["input"]))
        }
        fixture["invalidJson"].arrayValue(100).forEach {
            assertTrue("Rejected input: " + it, runCatching { ReferenceJson.decode((it as String).toByteArray()) }.isFailure)
        }
        assertTrue(runCatching { ReferenceJson.decode(byteArrayOf(0xC0.toByte(), 0xAF.toByte())) }.isFailure)
    }

    @Test fun bothKeysVerifyThePythonSignatureInput() {
        catalogs().forEach {
            val verified = verifier.verify(bytes(it), 0, "2.0.0")
            assertEquals(1L, verified.catalogRevision)
            assertArrayEquals(Base64.getDecoder().decode(fixture["canonicalSignedBase64"] as String), verified.canonicalSignedBytes)
            assertTrue(runCatching { ReferenceCatalogVerifier(emptyMap()).verify(bytes(it), 0, "2.0.0") }.isFailure)
        }
    }

    @Test fun tamperUnknownSchemaReplayAndOldAppAreRejected() {
        fixture["invalidCatalogs"].arrayValue(100).forEach {
            assertTrue(runCatching { verifier.verify(bytes(it), 0, "2.0.0") }.isFailure)
        }
        val catalog = catalogs().first()
        listOf(catalog + ("catalogRevision" to 2L), catalog + ("schemaVersion" to 2L), catalog + ("unknown" to true),
            catalog + ("signature" to (catalog["signature"].objectValue() + ("keyId" to "attacker"))),
            catalog + ("signature" to (catalog["signature"].objectValue() + ("algorithm" to "SHA1withRSA"))),
            catalog + ("signature" to (catalog["signature"].objectValue() + ("value" to "AAAA")))
        ).forEach { assertTrue(runCatching { verifier.verify(bytes(it), 0, "2.0.0") }.isFailure) }
        for (last in listOf(1L, 2L)) assertTrue(runCatching { verifier.verify(bytes(catalog), last, "2.0.0") }.isFailure)
        assertTrue(runCatching { verifier.verify(bytes(catalog), 0, "1.99.0") }.isFailure)
    }
}
