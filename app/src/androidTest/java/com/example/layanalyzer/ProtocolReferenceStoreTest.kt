package com.example.layanalyzer

import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteException
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.data.reference.ReferenceSearchQuery
import com.example.layanalyzer.data.reference.ReferenceSearchRepository
import com.example.layanalyzer.data.reference.download.ReferenceBodyDownload
import com.example.layanalyzer.data.reference.download.ReferenceDownloadManager
import com.example.layanalyzer.data.reference.download.ReferenceInstallPhase
import com.example.layanalyzer.data.reference.download.ReferenceOpenMode
import com.example.layanalyzer.data.reference.download.ReferenceStaging
import com.example.layanalyzer.data.reference.download.finishSha256
import com.example.layanalyzer.data.reference.runtime.EditionLocation
import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import com.example.layanalyzer.data.reference.runtime.ReferenceResource
import com.example.layanalyzer.data.reference.sections.REFERENCE_TEXT_NORMALIZATION
import com.example.layanalyzer.data.reference.sections.referenceTextHash
import com.example.layanalyzer.data.reference.storage.ReferenceBookmarkPosition
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentPart
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentStore
import com.example.layanalyzer.data.reference.storage.ReferenceRemoval
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.security.MessageDigest
import java.util.UUID
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ProtocolReferenceStoreTest {
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun readsOfflineByFullIdentityAndVerifiesActivePositionAndFts() = withWork { work ->
        val file = html(work)
        val root = File(work, "store")
        val doc = document(file, "rfc_html")
        ReferenceDocumentStore(context, root).use { store ->
            assertEquals(ReferenceOpenMode.Sections, store.install(doc, file) {})
        }
        ReferenceDocumentStore(context, root).use { store ->
            assertEquals(ReferenceOpenMode.Sections, store.installed(doc.identity))
            assertEquals(file.readText(), store.openSource(doc.identity)?.readText())
            val section = checkNotNull(store.openSection(doc.identity, "1"))
            assertEquals("Overview", section.title)
            assertTrue(section.text.readText().contains("Café window"))
            assertNull(store.openSection(doc.identity.copy(indexRevision = 2), "1"))
            assertNull(store.openSource(doc.identity.copy(editionId = "other-edition")))
            val location = position(doc)
            assertEquals(listOf(location), store.locations(location))
            assertEquals(emptyList<EditionLocation>(), store.locations(location.copy(textSha256 = "0".repeat(64))))
            assertEquals(emptyList<EditionLocation>(), store.locations(location.copy(bitRange = "7:0")))
            assertEquals(emptyList<EditionLocation>(), store.locations(location.copy(anchor = "missing")))
            database(root).use { db ->
                db.execSQL("INSERT INTO term_aliases(locale, alias, term) VALUES ('zh', '窗口', 'cafe')")
                db.rawQuery("""SELECT s.section_id, a.index_revision FROM document_fts f
                    JOIN document_sections s ON f.rowid = s.id JOIN document_artifacts a ON a.id = s.artifact_id
                    WHERE document_fts MATCH (SELECT term FROM term_aliases WHERE locale = 'zh' AND alias = ?)""",
                    arrayOf("窗口")).use {
                    assertTrue(it.moveToFirst())
                    assertEquals("1", it.getString(0))
                    assertEquals(1L, it.getLong(1))
                    assertFalse(it.moveToNext())
                }
            }
            section.html.writeText("changed")
            assertNull(store.openSection(doc.identity, "1"))
            assertEquals(emptyList<EditionLocation>(), store.locations(location))
        }
    }

    @Test
    fun rollsBackAfterRenameAndRestartsWithThePriorRevisionAndNoOrphans() = withWork { work ->
        val body = html(work)
        val root = File(work, "store")
        val document = document(body, "rfc_html")
        val next = document.copy(identity = document.identity.copy(indexRevision = 2))
        ReferenceDocumentStore(context, root).use { store ->
            store.install(document, body) {}
            val opened = checkNotNull(store.openSection(document.identity, "1"))
            database(root).use {
                it.execSQL("""CREATE TRIGGER fail_fixture BEFORE UPDATE OF state ON installation_jobs
                    WHEN NEW.state = 'ready' AND NEW.index_revision = 2
                    BEGIN SELECT RAISE(ABORT, 'fixture failure after rename'); END""")
            }
            val failed = runCatching { store.install(next, body) {} }
            assertTrue(failed.exceptionOrNull() is SQLiteException)
            assertNull(store.installed(next.identity))
            assertEquals(opened.html.readText(), store.openSection(document.identity, "1")?.html?.readText())
            assertEquals(1, File(root, "artifacts/${document.identity.artifactSha256}").listFiles()!!.size)
        }
        val orphan = File(root, "artifacts/${document.identity.artifactSha256}/${UUID.randomUUID()}").apply { mkdirs() }
        val partial = File(root, "staging/job-crashed").apply { mkdirs() }
        File(partial, "download.tmp").writeText("unfinished")
        database(root).use {
            it.execSQL("DROP TRIGGER fail_fixture")
            it.execSQL("UPDATE installation_jobs SET state = 'installing' WHERE index_revision = 2")
        }
        ReferenceDocumentStore(context, root).use { store ->
            store.recover()
            assertFalse(orphan.exists())
            assertFalse(partial.exists())
            database(root).use { db ->
                assertEquals("interrupted", db.rawQuery("SELECT state FROM installation_jobs WHERE index_revision = 2", null)
                    .use { assertTrue(it.moveToFirst()); it.getString(0) })
                assertEquals(1, db.rawQuery("SELECT COUNT(*) FROM document_fts WHERE document_fts MATCH 'window'", null)
                    .use { assertTrue(it.moveToFirst()); it.getInt(0) })
            }
            store.install(next, body) {}
            assertNotNull(store.openSection(document.identity, "1"))
            assertNotNull(store.openSection(next.identity, "1"))
        }
    }

    @Test
    fun cancelledInstallLeavesNothingReadyAndLegacyDocOpensExternally() = withWork { work ->
        val body = html(work)
        val root = File(work, "store")
        val document = document(body, "rfc_html")
        ReferenceDocumentStore(context, root).use { store ->
            val cancelled = runCatching {
                store.install(document, body) { if (it == ReferenceInstallPhase.Installing) throw CancellationException("fixture") }
            }
            assertTrue(cancelled.exceptionOrNull() is CancellationException)
            assertNull(store.installed(document.identity))
            val legacy = File(work, "source.doc").apply {
                writeBytes(byteArrayOf(0xd0.toByte(), 0xcf.toByte(), 0x11, 0xe0.toByte(), 0xa1.toByte(), 0xb1.toByte(), 0x1a, 0xe1.toByte()))
            }
            val fallback = document(legacy, "legacy_doc_zip").copy(availability = "external_only")
            assertEquals(ReferenceOpenMode.ExternalOnly, store.install(fallback, legacy) {})
            assertEquals(ReferenceOpenMode.ExternalOnly, store.installed(fallback.identity))
            assertNotNull(store.openSource(fallback.identity))
            assertNull(store.openSection(fallback.identity, "1"))
        }
    }

    @Test
    fun repeatedPrintedDocxSectionKeepsBothSlicesAndRejectsExactProof() = withWork { work ->
        val file = File(work, "source.docx")
        ZipOutputStream(file.outputStream()).use { zip ->
            zip.putNextEntry(ZipEntry("word/document.xml"))
            val paragraphs = listOf("1 Duplicate", "1 Duplicate").joinToString("") { value ->
                """<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>$value</w:t></w:r></w:p>"""
            }
            zip.write("""<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>$paragraphs</w:body></w:document>""".toByteArray())
            zip.closeEntry()
        }
        val doc = document(file, "3gpp_docx_zip")
        ReferenceDocumentStore(context, File(work, "store")).use { store ->
            store.install(doc, file) {}
            assertNotNull(store.openSection(doc.identity, "1"))
            assertNotNull(store.openSection(doc.identity, "duplicate-2-1"))
            val expected = position(doc).copy(kind = "section", sectionTitle = "Duplicate", anchor = null,
                textSha256 = referenceTextHash("1 Duplicate\n"))
            assertEquals(emptyList<EditionLocation>(), store.locations(expected))
        }
    }

    @Test
    fun independentRemovalAndSameIdentityRestoreKeepBookmarksAndOtherRevisions() = withWork { work ->
        val body = html(work)
        val doc = document(body, "rfc_html")
        val other = doc.copy(identity = doc.identity.copy(indexRevision = 2))
        val root = File(work, "store")
        val savedPosition = ReferenceBookmarkPosition("1", "1", "Overview", "definition")
        var downloads = 0
        val http = OkHttpClient.Builder().addInterceptor { chain ->
            downloads++
            Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1).code(200).message("OK")
                .body(body.readBytes().toResponseBody()).build()
        }.build()
        coroutineScope {
            ReferenceDocumentStore(context, root).use { store ->
                val manager = ReferenceDownloadManager(this, ReferenceStaging(root), ReferenceBodyDownload(http), store)
                val query = ReferenceSearchQuery("window", listOf(doc.identity))
                val search = ReferenceSearchRepository(store)
                store.install(doc, body) {}
                store.install(other, body) {}
                store.saveBookmark(doc.identity, doc.title, doc.version, savedPosition)
                store.saveBookmark(doc.identity, doc.title, doc.version, savedPosition)

                store.withReader(doc.identity) { reader ->
                    assertNotNull(reader)
                    assertEquals(ReferenceRemoval.InUse, store.remove(doc.identity, ReferenceDocumentPart.Source))
                    assertEquals(ReferenceRemoval.InUse, store.remove(doc.identity, ReferenceDocumentPart.Sections))
                }
                assertEquals(ReferenceRemoval.Removed, store.remove(doc.identity, ReferenceDocumentPart.Source))
                assertNull(store.openSource(doc.identity))
                assertNull(store.installed(doc.identity))
                assertEquals(listOf(position(doc)), store.locations(position(doc)))
                assertEquals(doc.identity, search.search(query).results.single().identity)
                store.withReader(doc.identity) { lease ->
                    val previous = checkNotNull(lease)
                    manager.request(doc).use { assertEquals(ReferenceInstallPhase.Ready, it.await().phase) }
                    assertTrue(checkNotNull(previous.read("1")).contains("Café window"))
                }
                assertEquals(1, downloads)

                assertEquals(ReferenceRemoval.Removed, store.remove(doc.identity, ReferenceDocumentPart.Sections))
                assertTrue(search.search(query).results.isEmpty())
                assertNull(store.openSection(doc.identity, "1"))
                assertNotNull(store.openSource(doc.identity))
                manager.request(doc.copy(status = "source_unavailable")).use {
                    assertEquals(ReferenceInstallPhase.Ready, it.await().phase)
                }
                assertEquals(1, downloads)
                assertNotNull(store.openSection(other.identity, "1"))
                val bookmark = store.bookmarks().single()
                assertEquals(doc.identity, bookmark.identity)
                assertEquals(savedPosition, bookmark.position)

                store.remove(doc.identity, ReferenceDocumentPart.Source)
                store.remove(doc.identity, ReferenceDocumentPart.Sections)
                manager.request(doc.copy(status = "source_unavailable")).use {
                    assertEquals(ReferenceInstallPhase.Failed, it.await().phase)
                }
                assertEquals(ReferenceRemoval.AlreadyAbsent, store.remove(doc.identity, ReferenceDocumentPart.Source))
            }
            ReferenceDocumentStore(context, root).use { store ->
                val record = store.storedDocuments().single { it.identity == doc.identity }
                assertEquals(0L, record.sourceBytes)
                assertEquals(0, record.sectionCount)
                assertEquals(doc.identity, record.descriptor?.identity)
                assertEquals(savedPosition, store.bookmarks().single().position)
                val manager = ReferenceDownloadManager(this, ReferenceStaging(root), ReferenceBodyDownload(http), store)
                manager.request(doc).use { assertEquals(ReferenceInstallPhase.Ready, it.await().phase) }
                assertEquals(body.readText(), store.openSource(doc.identity)?.readText())
                assertEquals(doc.identity, store.bookmarks().single().identity)
            }
        }
        assertEquals(2, downloads)
    }

    @Test
    fun failedRemovalRollsBackAndRestartFinishesCommittedCleanup() = withWork { work ->
        val body = html(work)
        val doc = document(body, "rfc_html")
        val root = File(work, "store")
        val installedFile = ReferenceDocumentStore(context, root).use { store ->
            store.install(doc, body) {}
            database(root).use { db ->
                db.execSQL("""CREATE TRIGGER fail_remove BEFORE DELETE ON document_sections
                    BEGIN SELECT RAISE(ABORT, 'fixture removal failure'); END""")
            }
            val failure = runCatching { store.remove(doc.identity, ReferenceDocumentPart.Sections) }.exceptionOrNull()
            assertTrue(failure is IOException && failure.cause is SQLiteException)
            assertNotNull(store.openSection(doc.identity, "1"))
            checkNotNull(store.openSource(doc.identity))
        }
        database(root).use { db ->
            db.execSQL("DROP TRIGGER fail_remove")
            db.execSQL("UPDATE document_artifacts SET body_present = 0")
        }
        assertTrue(installedFile.isFile)
        ReferenceDocumentStore(context, root).use { store ->
            store.recover()
            assertFalse(installedFile.exists())
            assertNull(store.openSource(doc.identity))
            assertNotNull(store.openSection(doc.identity, "1"))
        }
    }

    @Test
    fun migratesExistingInstallationAndOriginalBookmarkColumns() = withWork { work ->
        val body = html(work)
        val doc = document(body, "rfc_html")
        val root = File(work, "store")
        ReferenceDocumentStore(context, root).use { store -> store.install(doc, body) {} }
        database(root).use { db ->
            // Keep the same installed files and section evidence under their original v1 row.
            db.execSQL("CREATE TABLE old_artifacts AS SELECT id, edition_id, artifact_sha256, index_revision, " +
                "install_id, source_format, open_mode, body_name, body_bytes, section_count FROM document_artifacts")
            db.execSQL("DROP TABLE document_artifacts")
            db.execSQL("""CREATE TABLE document_artifacts (
                id INTEGER PRIMARY KEY AUTOINCREMENT, edition_id TEXT NOT NULL, artifact_sha256 TEXT NOT NULL,
                index_revision INTEGER NOT NULL, install_id TEXT NOT NULL UNIQUE, source_format TEXT NOT NULL,
                open_mode TEXT NOT NULL, body_name TEXT NOT NULL, body_bytes INTEGER NOT NULL, section_count INTEGER NOT NULL,
                UNIQUE (edition_id, artifact_sha256, index_revision)
            )""")
            db.execSQL("INSERT INTO document_artifacts SELECT * FROM old_artifacts")
            db.execSQL("DROP TABLE old_artifacts")
            db.execSQL("DROP TABLE document_bookmarks")
            db.execSQL("""CREATE TABLE document_bookmarks (
                id INTEGER PRIMARY KEY, edition_id TEXT NOT NULL, artifact_sha256 TEXT NOT NULL,
                index_revision INTEGER NOT NULL, location_id TEXT NOT NULL, created_at INTEGER NOT NULL
            )""")
            db.execSQL("INSERT INTO document_bookmarks VALUES (1, ?, ?, 1, '1', 0)",
                arrayOf(doc.identity.editionId, doc.identity.artifactSha256))
            db.execSQL("DROP TABLE clause_annotations")
            db.version = 1
        }
        ReferenceDocumentStore(context, root).use { upgraded ->
            assertEquals(ReferenceOpenMode.Sections, upgraded.installed(doc.identity))
            assertNotNull(upgraded.openSection(doc.identity, "1"))
            assertEquals(doc.identity, upgraded.bookmarks().single().identity)
            assertEquals("1", upgraded.bookmarks().single().position.fileKey)
        }
    }

    private fun position(doc: ReferenceDocumentArtifact) = EditionLocation(doc.identity, "sample", "1", "Overview", "paragraph",
        "definition", null, null, null, null, referenceTextHash("Café window"), REFERENCE_TEXT_NORMALIZATION, doc.format, null)

    private fun html(work: File) = File(work, "source.html").apply {
        writeText("""<!doctype html><html><body><section id="section-1"><h2>1 Overview</h2><p id="definition">Café window</p></section></body></html>""")
    }

    private fun document(file: File, format: String): ReferenceDocumentArtifact {
        val hash = MessageDigest.getInstance("SHA-256").apply { update(file.readBytes()) }.finishSha256()
        val resource = ReferenceResource("https://www.rfc-editor.org/example", "none", file.length().toInt(), hash, file.length().toInt(), hash)
        return ReferenceDocumentArtifact(ReferenceIndexIdentity("fixture-edition", hash, 1), "Fixture", "1", null,
            format, "structure_only", "document_available", resource, resource)
    }

    private fun database(root: File) = SQLiteDatabase.openDatabase(File(root, "reference.db").path, null, SQLiteDatabase.OPEN_READWRITE)

    private fun withWork(block: suspend (File) -> Unit) = runBlocking {
        val work = Files.createTempDirectory(context.cacheDir.toPath(), "reference-store-test-").toFile()
        try { block(work) } finally { work.deleteRecursively() }
    }
}
