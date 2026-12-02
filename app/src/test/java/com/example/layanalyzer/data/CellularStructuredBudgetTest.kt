package com.example.layanalyzer.data

import com.example.layanalyzer.capture.cellular.*
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class CellularStructuredBudgetTest {
    @get:Rule val temporary = TemporaryFolder()

    private class TrackingIo : CellularRawIo() {
        val closed = mutableListOf<Boolean>()
        override fun syncDirectory(directory: File) {}
        override fun structuredReader(file: File, budget: CellularStructuredBudget, cancelled: () -> Boolean): BufferedReader {
            val input = super.structuredReader(file, budget, cancelled)
            val index = closed.size
            closed += false
            return object : BufferedReader(input) {
                override fun close() {
                    try { super.close() } finally { closed[index] = true }
                }
            }
        }
        fun assertClosed(minimum: Int = 2) {
            assertTrue("Expected at least $minimum opened readers, got ${closed.size}", closed.size >= minimum)
            assertTrue("Leaked structured readers: $closed", closed.all { it })
        }
    }

    private fun repository(io: CellularRawIo = TrackingIo()) =
        CellularRawRepository(temporary.newFolder(), temporary.newFolder(), io)

    private data class Fixture(val repository: CellularRawRepository, val manifest: CellularRawManifest, val sizes: List<Long>) {
        val total get() = sizes.sum()
    }

    // Use production conversion, then distribute its rows across separately bound artifacts.
    private fun fixture(mixed: Boolean = false): Fixture {
        val repository = repository()
        val original = CellularLteConversion(repository).convert(CellularStorageFixtures.save(repository).captureId)
        val rows = GZIPInputStream(repository.asset(original.captureId, original.structuredArtifacts.single().file)
            .inputStream()).bufferedReader().use { it.readLines() }
        assertTrue(rows.size > 1)
        val sizes = rows.map { (it + '\n').toByteArray(Charsets.UTF_8).size.toLong() }
        val artifacts = rows.mapIndexed { index, row ->
            val compressed = !mixed || index % 2 == 0
            val name = "structured-${1001 + index}.jsonl" + if (compressed) ".gz" else ""
            val file = repository.asset(original.captureId, name)
            if (compressed) GZIPOutputStream(file.outputStream()).use { it.write((row + '\n').toByteArray(Charsets.UTF_8)) }
            else file.writeText(row + '\n')
            RawStructuredArtifact(name, 1, file.length(), LacdArchive.sha256(file))
        }
        val index = repository.asset(original.captureId, original.conversionIndex!!.file)
        val rewritten = index.readLines().map { line ->
            JSONObject(line).also { value ->
                val subrecords = value.optJSONArray("subrecords")
                if (subrecords != null) for (i in 0 until subrecords.length()) {
                    subrecords.getJSONObject(i).optJSONObject("structuredRef")?.let { ref ->
                        ref.put("file", artifacts[ref.getInt("row") - 1].file).put("row", 1)
                    }
                }
            }.toString()
        }
        index.writeText(rewritten.joinToString("\n", postfix = "\n"))
        val manifest = original.copy(structuredArtifacts = artifacts,
            conversionIndex = original.conversionIndex.copy(lengthBytes = index.length(), sha256 = LacdArchive.sha256(index)))
        repository.store(manifest)
        repository.validateTransfer(manifest) { false }
        return Fixture(repository, manifest, sizes)
    }

    private fun bundle(fixture: Fixture): ByteArray = ByteArrayOutputStream().also {
        CellularSessionBundle(fixture.repository).export(fixture.manifest.captureId, it)
    }.toByteArray()

    private fun assertNoImport(target: CellularRawRepository) {
        assertTrue(target.ids().isEmpty())
        assertTrue(target.history().isEmpty())
        assertTrue(target.root.parentFile!!.listFiles()!!.none { it.name.startsWith("cellular-transfer-") })
    }

    private fun repack(bytes: ByteArray, change: (MutableMap<String, ByteArray>) -> Unit): ByteArray {
        val entries = ZipInputStream(bytes.inputStream()).use { input ->
            linkedMapOf<String, ByteArray>().apply {
                while (true) put(input.nextEntry?.name ?: break, input.readBytes())
            }
        }
        change(entries)
        return ByteArrayOutputStream().also { buffer ->
            ZipOutputStream(buffer).use { output -> entries.forEach { (name, value) ->
                output.putNextEntry(ZipEntry(name))
                output.write(value)
                output.closeEntry()
            } }
        }.toByteArray()
    }

    private fun changedArtifact(fixture: Fixture, change: (ByteArray) -> ByteArray): ByteArray =
        repack(bundle(fixture)) { entries ->
            val name = fixture.manifest.structuredArtifacts[1].file
            val changed = change(entries.getValue(name))
            entries[name] = changed
            fun sha(bytes: ByteArray) = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
                .joinToString("") { "%02x".format(it) }
            val manifest = JSONObject(entries.getValue("manifest.json").toString(Charsets.UTF_8))
            manifest.getJSONObject("cellular").getJSONArray("structuredArtifacts").getJSONObject(1)
                .put("lengthBytes", changed.size).put("sha256", sha(changed))
            entries["manifest.json"] = manifest.toString().toByteArray(Charsets.UTF_8)
            entries["session.json"] = JSONObject(entries.getValue("session.json").toString(Charsets.UTF_8))
                .put("manifestSha256", sha(entries.getValue("manifest.json"))).toString().toByteArray(Charsets.UTF_8)
        }

    private fun gzip(bytes: ByteArray) = ByteArrayOutputStream().also { output ->
        GZIPOutputStream(output).use { it.write(bytes) }
    }.toByteArray()

    @Test fun validationRejectsCumulativeExpansionAcrossCompressedFiles() {
        val fixture = fixture()
        val limit = fixture.total - 1
        assertTrue(fixture.sizes.all { it <= limit })
        assertEquals(RawFailure.Quota, assertThrows(RawArchiveException::class.java) {
            fixture.repository.validateTransfer(fixture.manifest, limit) { false }
        }.reason)
    }

    @Test fun legacyPlainAndCompressedArtifactsShareTheSameBudget() {
        val fixture = fixture(mixed = true)
        assertEquals(RawFailure.Quota, assertThrows(RawArchiveException::class.java) {
            fixture.repository.validateTransfer(fixture.manifest, fixture.total - 1) { false }
        }.reason)
    }

    @Test fun exactTotalIsAcceptedAndEachValidationGetsAFreshBudget() {
        val fixture = fixture()
        repeat(2) { fixture.repository.validateTransfer(fixture.manifest, fixture.total) { false } }
        val bytes = bundle(fixture)
        repeat(2) {
            val io = TrackingIo()
            val target = repository(io)
            assertEquals(fixture.manifest, CellularSessionBundle(target, fixture.total).import(bytes.inputStream()))
            assertEquals(2, target.page(fixture.manifest.captureId).size)
            io.assertClosed()
            assertTrue(target.root.parentFile!!.listFiles()!!.none { it.name.startsWith("cellular-transfer-") })
        }
    }

    @Test fun overBudgetImportCleansStagingAndCanBeRetried() {
        val fixture = fixture()
        val bytes = bundle(fixture)
        val io = TrackingIo()
        val target = repository(io)
        assertEquals(RawFailure.Quota, assertThrows(RawArchiveException::class.java) {
            CellularSessionBundle(target, fixture.total - 1).import(bytes.inputStream())
        }.reason)
        assertNoImport(target)
        io.assertClosed()
        assertEquals(fixture.manifest, CellularSessionBundle(target, fixture.total).import(bytes.inputStream()))
        io.assertClosed()
    }

    @Test fun overBudgetExportReleasesItsSessionLease() {
        val fixture = fixture()
        val output = ByteArrayOutputStream()
        assertEquals(RawFailure.Quota, assertThrows(RawArchiveException::class.java) {
            CellularSessionBundle(fixture.repository, fixture.total - 1).export(fixture.manifest.captureId, output)
        }.reason)
        assertEquals(0, output.size())
        CaptureFileAccess.idle(listOf(fixture.repository.directory(fixture.manifest.captureId))) {
            assertEquals(fixture.manifest, fixture.repository.read(fixture.manifest.captureId))
        }
    }

    @Test fun cancellingWithSeveralOpenArtifactsClosesReadersAndRemovesStaging() {
        val fixture = fixture()
        val bytes = bundle(fixture)
        val io = TrackingIo()
        val target = repository(io)
        assertEquals(RawFailure.Cancelled, assertThrows(RawArchiveException::class.java) {
            CellularSessionBundle(target).import(bytes.inputStream()) { io.closed.size >= 2 }
        }.reason)
        io.assertClosed()
        assertNoImport(target)
        assertEquals(fixture.manifest, CellularSessionBundle(target).import(bytes.inputStream()))
        io.assertClosed()
    }

    @Test fun truncatedArtifactWithValidHashesClosesEveryReaderAndRemovesStaging() {
        val fixture = fixture()
        val bytes = changedArtifact(fixture) { it.copyOf(it.size - 5) }
        val io = TrackingIo()
        val target = repository(io)
        assertEquals(RawFailure.Corrupt, assertThrows(RawArchiveException::class.java) {
            CellularSessionBundle(target).import(bytes.inputStream())
        }.reason)
        io.assertClosed()
        assertNoImport(target)
    }

    @Test fun invalidGzipHeaderClosesPreviouslyOpenedArtifactsAndRemovesStaging() {
        val fixture = fixture()
        val bytes = changedArtifact(fixture) { byteArrayOf(1, 2, 3) }
        val io = TrackingIo()
        val target = repository(io)
        assertEquals(RawFailure.Corrupt, assertThrows(RawArchiveException::class.java) {
            CellularSessionBundle(target).import(bytes.inputStream())
        }.reason)
        io.assertClosed(minimum = 1)
        assertNoImport(target)
    }

    @Test fun fieldCountAndRecordBindingRemainIndependentOfTheExpansionBudget() {
        val fixture = fixture()
        for (tooManyFields in listOf(false, true)) {
            val bytes = changedArtifact(fixture) { compressed ->
                val row = JSONObject(GZIPInputStream(compressed.inputStream()).bufferedReader().use { it.readText() })
                if (tooManyFields) row.put("fields", JSONArray(List(135) { JSONObject().put("name", "synthetic") }))
                else row.put("recordId", 999)
                gzip((row.toString() + '\n').toByteArray(Charsets.UTF_8))
            }
            val io = TrackingIo()
            val target = repository(io)
            assertEquals(RawFailure.Binding, assertThrows(RawArchiveException::class.java) {
                CellularSessionBundle(target).import(bytes.inputStream())
            }.reason)
            io.assertClosed()
            assertNoImport(target)
        }
    }

    @Test fun storedLengthAndHashChecksStillRejectTamperingBeforeExpansion() {
        val fixture = fixture()
        val original = bundle(fixture)
        val name = fixture.manifest.structuredArtifacts[1].file
        for (changedLength in listOf(false, true)) {
            val bytes = repack(original) { entries ->
                val stored = entries.getValue(name)
                entries[name] = if (changedLength) stored + byteArrayOf(0) else stored.copyOf().also {
                    it[it.lastIndex] = (it.last().toInt() xor 1).toByte()
                }
            }
            val io = TrackingIo()
            val target = repository(io)
            assertEquals(RawFailure.Corrupt, assertThrows(RawArchiveException::class.java) {
                CellularSessionBundle(target).import(bytes.inputStream())
            }.reason)
            assertTrue(io.closed.isEmpty())
            assertNoImport(target)
        }
    }
}
