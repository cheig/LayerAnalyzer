package com.example.layanalyzer.data.reference.storage

import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteException
import com.example.layanalyzer.data.reference.ReferenceJson
import com.example.layanalyzer.data.reference.objectValue
import com.example.layanalyzer.data.reference.download.REFERENCE_SHA256
import com.example.layanalyzer.data.reference.download.ReferenceArtifactInstaller
import com.example.layanalyzer.data.reference.download.ReferenceInstallPhase
import com.example.layanalyzer.data.reference.download.ReferenceOpenMode
import com.example.layanalyzer.data.reference.download.ReferenceStaging
import com.example.layanalyzer.data.reference.download.deleteReferenceTree
import com.example.layanalyzer.data.reference.download.finishSha256
import com.example.layanalyzer.data.reference.runtime.EditionLocation
import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import com.example.layanalyzer.data.reference.runtime.ReferenceInstalledIndex
import com.example.layanalyzer.data.reference.sections.DocxSectionSlicer
import com.example.layanalyzer.data.reference.sections.REFERENCE_TEXT_NORMALIZATION
import com.example.layanalyzer.data.reference.sections.ReferenceSection
import com.example.layanalyzer.data.reference.sections.RfcSectionSlicer
import com.example.layanalyzer.data.reference.sections.RfcTcpHeaderPositions
import java.io.Closeable
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardOpenOption.CREATE
import java.nio.file.StandardOpenOption.WRITE
import java.nio.file.attribute.BasicFileAttributes
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext

internal data class InstalledReferenceSection(val title: String, val html: File, val text: File)

/** SQLite rows are the commit point. A renamed directory without a row is unreachable and recoverable. */
internal class ReferenceDocumentStore(
    context: Context,
    private val root: File,
    private val staging: ReferenceStaging = ReferenceStaging(root)
) : ReferenceArtifactInstaller, ReferenceInstalledIndex, Closeable {
    private val database = ReferenceDatabase(context, File(root, "reference.db"))
    private val artifacts = File(root, "artifacts")
    private val verifiedBodies = ConcurrentHashMap<String, Long>()
    private val checkedSectionCounts = ConcurrentHashMap.newKeySet<String>()
    private val tcpHeaders = ConcurrentHashMap<String, RfcTcpHeaderPositions>()
    private val updates = MutableStateFlow(0L)
    val changes = updates.asStateFlow()
    @Volatile private var recovered = false

    suspend fun recover() = readDatabase { Unit }

    override suspend fun installed(index: ReferenceIndexIdentity): ReferenceOpenMode? = readDatabase { db ->
        ready(db, index)?.mode
    }

    suspend fun readerMode(index: ReferenceIndexIdentity): ReferenceOpenMode? = readDatabase { db -> readable(db, index)?.mode }

    suspend fun historicalDocument(index: ReferenceIndexIdentity): ReferenceDocumentArtifact? = readDatabase { db ->
        artifactRow(db, index)?.document(index)
    }

    suspend fun openSection(index: ReferenceIndexIdentity, fileKey: String): InstalledReferenceSection? =
        withDirectoryLease(
            read = { db ->
                val artifact = readableMetadata(db, index)?.takeIf { it.mode == ReferenceOpenMode.Sections }
                    ?: return@withDirectoryLease null
                val row = sectionRows(db, artifact.id, "file_key", fileKey).singleOrNull()
                    ?: return@withDirectoryLease null
                artifactDirectory(index, artifact.installId) to (artifact to row)
            },
            use = { _, (artifact, row) ->
                val checkActive = currentCoroutineContext()::ensureActive
                if (artifact.bodyPresent) verifiedSource(index, artifact, checkActive)
                sectionFiles(index, artifact, row, checkActive)
            }
        )

    suspend fun openSource(index: ReferenceIndexIdentity): File? = withDirectoryLease(
        read = { db ->
            val artifact = committed(db, index) ?: return@withDirectoryLease null
            artifactDirectory(index, artifact.installId) to artifact
        },
        use = { _, artifact ->
            verifiedSource(index, artifact, currentCoroutineContext()::ensureActive)
        }
    )

    suspend fun storedDocuments(): List<ReferenceStoredDocument> = readDatabase { db ->
        db.rawQuery(
            "SELECT edition_id, artifact_sha256, index_revision, $ARTIFACT_COLUMNS FROM document_artifacts", null
        ).use { rows ->
            buildList {
                while (rows.moveToNext()) {
                    val index = rows.indexAt(0)
                    val row = rows.artifactAt(3)
                    val directory = artifactDirectory(index, row.installId)
                    val marked = hasManifest(index, row)
                    val source = File(directory, "raw/${row.bodyName}")
                    add(ReferenceStoredDocument(index, row.document(index), row.mode,
                        row.bodyBytes.takeIf { marked && row.bodyPresent && source.isFile && source.length() == it } ?: 0,
                        row.sectionCount.takeIf { marked && hasSections(db, index, row) } ?: 0))
                }
            }
        }
    }

    suspend fun storageUsage(): ReferenceStorageUsage = withContext(Dispatchers.IO) {
        if (!root.isDirectory) return@withContext ReferenceStorageUsage(0, 0, 0, 0)
        val checkActive = currentCoroutineContext()::ensureActive
        var source = 0L
        var sections = 0L
        var databaseBytes = 0L
        var cache = 0L
        val rootPath = root.toPath()
        Files.walkFileTree(rootPath, object : SimpleFileVisitor<Path>() {
            override fun preVisitDirectory(dir: Path, attrs: BasicFileAttributes): FileVisitResult {
                checkActive()
                return if (attrs.isSymbolicLink) FileVisitResult.SKIP_SUBTREE else FileVisitResult.CONTINUE
            }

            override fun visitFile(path: Path, attrs: BasicFileAttributes): FileVisitResult {
                checkActive()
                if (!attrs.isRegularFile) return FileVisitResult.CONTINUE
                val relative = rootPath.relativize(path)
                val size = attrs.size()
                val name = relative.getName(0).toString()
                when {
                    name == "artifacts" && relative.nameCount > 4 -> when (relative.getName(3).toString()) {
                        "raw" -> source += size
                        "sections", "media" -> sections += size
                        else -> cache += size
                    }
                    name == "reference.db" || name.startsWith("reference.db-") -> databaseBytes += size
                    else -> cache += size
                }
                return FileVisitResult.CONTINUE
            }

            override fun visitFileFailed(file: Path, exc: IOException): FileVisitResult {
                if (exc is NoSuchFileException) return FileVisitResult.CONTINUE
                throw exc
            }
        })
        ReferenceStorageUsage(source, sections, databaseBytes, cache)
    }

    suspend fun remove(
        index: ReferenceIndexIdentity, part: ReferenceDocumentPart, descriptor: ReferenceDocumentArtifact? = null
    ): ReferenceRemoval = writeDatabase { db ->
        validateIdentity(index)
        val row = artifactRow(db, index) ?: return@writeDatabase ReferenceRemoval.AlreadyAbsent
        val directory = artifactDirectory(index, row.installId)
        if (directory.canonicalPath in activeReaders) return@writeDatabase ReferenceRemoval.InUse
        val column = when (part) {
            ReferenceDocumentPart.Source -> if (row.bodyPresent) "body_present" else null
            ReferenceDocumentPart.Sections -> if (row.sectionsPresent) "sections_present" else null
        } ?: return@writeDatabase ReferenceRemoval.AlreadyAbsent
        val id = arrayOf(row.id.toString())
        db.referenceTransaction {
            db.update("document_artifacts", ContentValues().apply {
                put(column, 0)
                if (descriptor?.identity == index) put("descriptor", ReferenceJson.encode(descriptor.record()))
            }, "id = ?", id)
            if (part == ReferenceDocumentPart.Sections) db.delete("document_sections", "artifact_id = ?", id)
        }
        if (part == ReferenceDocumentPart.Source) verifiedBodies.remove(row.installId)
        else {
            tcpHeaders.remove(row.installId)
            checkedSectionCounts.remove(row.installId)
        }
        updates.update { it + 1 }
        try {
            pruneParts(directory, row.bodyPresent && part != ReferenceDocumentPart.Source,
                row.sectionsPresent && part != ReferenceDocumentPart.Sections)
        } catch (failure: IOException) {
            recovered = false
            throw failure
        }
        ReferenceRemoval.Removed
    }

    suspend fun annotation(index: ReferenceIndexIdentity, location: String) = readDatabase { db ->
        db.rawQuery("SELECT note, linked_field, highlighted FROM clause_annotations WHERE $IDENTITY_SQL AND location_id = ?",
            index.args() + location).use {
            if (it.moveToFirst()) ClauseAnnotation(it.getString(0), it.getString(1), it.getInt(2) == 1) else null
        }
    }

    suspend fun annotate(index: ReferenceIndexIdentity, location: String, value: ClauseAnnotation) = writeDatabase { db ->
        validateIdentity(index)
        require(value.note.length <= 4096 && value.link.length <= 256 && location.length <= 512)
        if (value == ClauseAnnotation()) {
            db.delete("clause_annotations", "$IDENTITY_SQL AND location_id = ?", index.args() + location)
        } else {
            db.replaceOrThrow("clause_annotations", null, ContentValues().apply {
                putIndex(index)
                put("location_id", location)
                put("note", value.note)
                put("linked_field", value.link)
                put("highlighted", if (value.highlighted) 1 else 0)
            })
        }
        Unit
    }

    suspend fun bookmarks(): List<ReferenceBookmark> = readDatabase { db ->
        db.rawQuery("""SELECT id, edition_id, artifact_sha256, index_revision, document_title, document_version,
            location_id, section_id, section_title, anchor, page_index FROM document_bookmarks ORDER BY created_at DESC, id DESC""", null)
            .use { rows ->
                buildList {
                    while (rows.moveToNext()) {
                        val index = rows.indexAt(1)
                        val page = if (rows.isNull(10)) null else rows.getInt(10)
                        add(ReferenceBookmark(rows.getLong(0), index, rows.getString(4) ?: index.editionId,
                            rows.getString(5).orEmpty(), ReferenceBookmarkPosition(
                                rows.getString(6).takeIf { page == null }, rows.getString(7), rows.getString(8), rows.getString(9), page)))
                    }
                }
            }
    }

    suspend fun saveBookmark(index: ReferenceIndexIdentity, title: String, version: String, position: ReferenceBookmarkPosition) =
        writeDatabase { db ->
            validateIdentity(index)
            val fileKey = position.fileKey
            val page = position.pageIndex
            require((fileKey != null && REFERENCE_READER_KEY.matches(fileKey) && page == null) ||
                (fileKey == null && page != null && page >= 0))
            val location = fileKey ?: "page:$page"
            val existing = db.rawQuery(
                """SELECT id FROM document_bookmarks WHERE $IDENTITY_SQL AND location_id = ? AND COALESCE(anchor, '') = ?""",
                index.args() + arrayOf(location, position.anchor.orEmpty())
            ).use { if (it.moveToFirst()) it.getLong(0) else null }
            if (existing == null) {
                db.insertOrThrow("document_bookmarks", null, ContentValues().apply {
                    putIndex(index)
                    put("location_id", location)
                    put("created_at", System.currentTimeMillis())
                    put("document_title", title)
                    put("document_version", version)
                    put("section_id", position.sectionId)
                    put("section_title", position.sectionTitle)
                    put("anchor", position.anchor)
                    put("page_index", page)
                })
                updates.update { it + 1 }
            }
        }

    suspend fun removeBookmark(id: Long) = writeDatabase { db ->
        if (db.delete("document_bookmarks", "id = ?", arrayOf(id.toString())) != 0) updates.update { it + 1 }
    }

    internal suspend fun <T> searchSnapshot(
        indexes: List<ReferenceIndexIdentity>, search: (SQLiteDatabase, List<Pair<ReferenceIndexIdentity, Long>>) -> T
    ): T = withContext(Dispatchers.IO) {
        require(indexes.size <= 128)
        val db = try {
            openDatabase()
        } catch (failure: SQLiteException) {
            throw IOException("Reference index unavailable", failure)
        }
        val releases = mutableListOf<Pair<File, () -> Unit>>()
        try {
            val candidates = synchronized(readersLock) {
                indexes.distinct().mapNotNull { index ->
                    val artifact = readableMetadata(db, index)?.takeIf { it.mode == ReferenceOpenMode.Sections }
                        ?: return@mapNotNull null
                    val directory = artifactDirectory(index, artifact.installId)
                    releases += directory to holdDirectory(directory)
                    Triple(index, artifact, directory)
                }
            }
            val checkActive = currentCoroutineContext()::ensureActive
            val available = candidates.mapNotNull { (index, artifact, _) ->
                if (!artifact.bodyPresent || verifiedSource(index, artifact, checkActive) != null) index to artifact.id else null
            }
            search(db, available)
        } catch (failure: SQLiteException) {
            throw IOException("Reference index unavailable", failure)
        } finally {
            releases.forEach { (_, release) -> release() }
            releases.forEach { (directory, _) -> cleanRetired(directory) }
        }
    }

    suspend fun withReader(index: ReferenceIndexIdentity, read: suspend (ReferenceReadingLease?) -> Unit) {
        var reader: ReferenceReadingLease? = null
        var pendingLease: Pair<File, () -> Unit>? = null
        try {
            val loaded = withContext(Dispatchers.IO) {
                try {
                    val db = openDatabase()
                    val snapshot = synchronized(readersLock) {
                        val artifact = readableMetadata(db, index) ?: return@synchronized null
                        val directory = artifactDirectory(index, artifact.installId)
                        val release = holdDirectory(directory)
                        pendingLease = directory to release
                        val sections = db.rawQuery(
                            """SELECT file_key, section_id, title, level, html_sha256, text_sha256
                                FROM document_sections WHERE artifact_id = ? ORDER BY ordinal""",
                            arrayOf(artifact.id.toString())
                        ).use { rows ->
                            buildList {
                                while (rows.moveToNext()) add(ReferenceReaderSection(
                                    rows.getString(0), rows.getString(1), rows.getString(2), rows.getInt(3),
                                    rows.getString(4), rows.getString(5)))
                            }
                        }
                        val anchors = if (artifact.format == "rfc_html") db.rawQuery(
                            """SELECT l.anchor, MIN(s.section_id) FROM document_locations l
                                JOIN document_sections s ON s.id = l.section
                                WHERE s.artifact_id = ? AND l.anchor IS NOT NULL
                                GROUP BY l.anchor HAVING COUNT(*) = 1""",
                            arrayOf(artifact.id.toString())
                        ).use { rows ->
                            buildMap { while (rows.moveToNext()) put(rows.getString(0), rows.getString(1)) }
                        } else emptyMap()
                        Triple(artifact, directory, Pair(sections, anchors))
                    } ?: return@withContext null
                    val (artifact, directory, data) = snapshot
                    val checkActive = currentCoroutineContext()::ensureActive
                    val source = verifiedSource(index, artifact, checkActive)
                    if (artifact.bodyPresent && source == null) return@withContext null
                    val release = checkNotNull(pendingLease).second
                    pendingLease = null
                    ReferenceReadingLease(index, artifact.format, artifact.mode, directory, source,
                        data.first, data.second, release)
                } catch (failure: SQLiteException) {
                    throw IOException("Reference index unavailable", failure)
                }
            }
            reader = loaded
            read(reader)
        } finally {
            pendingLease?.let { (directory, release) ->
                release()
                cleanRetired(directory)
            }
            reader?.close()
            reader?.let { cleanRetired(it.directory) }
        }
    }

    suspend fun <T> withSource(index: ReferenceIndexIdentity, use: suspend (File) -> T): T? = withDirectoryLease(
        read = { db ->
            val artifact = committed(db, index) ?: return@withDirectoryLease null
            artifactDirectory(index, artifact.installId) to artifact
        },
        use = { _, artifact ->
            val source = verifiedSource(index, artifact, currentCoroutineContext()::ensureActive) ?: return@withDirectoryLease null
            use(source)
        }
    )

    private suspend fun <T, D> withDirectoryLease(
        read: (SQLiteDatabase) -> Pair<File, D>?,
        use: suspend (File, D) -> T?
    ): T? {
        var directory: File? = null
        var release: (() -> Unit)? = null
        return try {
            val payload = withContext(Dispatchers.IO) {
                try {
                    val db = openDatabase()
                    synchronized(readersLock) {
                        read(db)?.also { (dir, _) ->
                            directory = dir
                            release = holdDirectory(dir)
                        }
                    }
                } catch (failure: SQLiteException) {
                    throw IOException("Reference index unavailable", failure)
                }
            } ?: return null
            use(payload.first, payload.second)
        } finally {
            release?.invoke()
            directory?.let { cleanRetired(it) }
        }
    }

    override suspend fun restoreFromLocalSource(
        document: ReferenceDocumentArtifact, onPhase: (ReferenceInstallPhase) -> Unit
    ): ReferenceOpenMode? = withSource(document.identity) { install(document, it, onPhase) }

    private fun holdDirectory(directory: File): () -> Unit {
        val key = directory.canonicalPath
        activeReaders[key] = (activeReaders[key] ?: 0) + 1
        return {
            synchronized(readersLock) {
                val count = activeReaders.getValue(key)
                if (count == 1) activeReaders.remove(key) else activeReaders[key] = count - 1
            }
        }
    }

    override suspend fun locations(expected: EditionLocation): List<EditionLocation>? {
        val snapshot = withContext(Dispatchers.IO) {
            try {
                val db = openDatabase()
                synchronized(readersLock) {
                    val artifact = readableMetadata(db, expected.index) ?: return@synchronized LocationsLookup.Missing
                    if (artifact.mode != ReferenceOpenMode.Sections || expected.format != artifact.format ||
                        expected.normalizationRule != REFERENCE_TEXT_NORMALIZATION || expected.kind !in SUPPORTED_LOCATIONS ||
                        expected.iei != null || expected.rowKey != null || expected.pageIndex != null ||
                        (artifact.format == "rfc_txt" && (expected.kind != "section" || expected.anchor != null ||
                            expected.tableId != null || expected.bitRange != null)) ||
                        (artifact.format == "rfc_html" && expected.anchor.isNullOrBlank())
                    ) return@synchronized LocationsLookup.Empty
                    val section = sectionRows(db, artifact.id, "section_id", expected.sectionId).singleOrNull()
                        ?: return@synchronized LocationsLookup.Empty
                    if (section.title != expected.sectionTitle) return@synchronized LocationsLookup.Empty
                    val indexedKind = if (expected.kind == "bitfield") "paragraph" else expected.kind
                    val matchedRow = db.rawQuery(
                        "SELECT anchor, table_id, text_sha256 FROM document_locations WHERE section = ? AND kind = ?",
                        arrayOf(section.id.toString(), indexedKind)
                    ).use { rows ->
                        var matchingAddress = 0
                        var hashMatches = false
                        while (rows.moveToNext()) {
                            if ((expected.anchor == null || expected.anchor == rows.getString(0)) && expected.tableId == rows.getString(1)) {
                                matchingAddress++
                                hashMatches = expected.textSha256 == rows.getString(2)
                            }
                        }
                        matchingAddress == 1 && hashMatches
                    }
                    if (!matchedRow) return@synchronized LocationsLookup.Empty
                    val directory = artifactDirectory(expected.index, artifact.installId)
                    val release = holdDirectory(directory)
                    LocationsLookup.Verify(artifact, section, directory, release)
                }
            } catch (failure: SQLiteException) {
                throw IOException("Reference index unavailable", failure)
            }
        }
        return when (snapshot) {
            LocationsLookup.Missing -> null
            LocationsLookup.Empty -> emptyList()
            is LocationsLookup.Verify -> try {
                withContext(Dispatchers.IO) {
                    val checkActive = currentCoroutineContext()::ensureActive
                    if (snapshot.artifact.bodyPresent && verifiedSource(expected.index, snapshot.artifact, checkActive) == null) {
                        return@withContext null
                    }
                    val files = sectionFiles(expected.index, snapshot.artifact, snapshot.section, checkActive)
                        ?: return@withContext emptyList()
                    if (expected.bitRange != null || expected.kind == "bitfield") {
                        if (expected.index.editionId != "ietf-rfc-9293-en" || expected.sectionId != "3.1" ||
                            snapshot.artifact.format != "rfc_html" || expected.anchor == null || expected.bitRange == null
                        ) return@withContext emptyList()
                        val header = tcpHeaders.computeIfAbsent(snapshot.artifact.installId) {
                            RfcTcpHeaderPositions.read(files.html)
                        }
                        if (!header.matches(expected.anchor, expected.kind, expected.bitRange)) return@withContext emptyList()
                    }
                    listOf(expected)
                }
            } finally {
                snapshot.release()
                cleanRetired(snapshot.directory)
            }
        }
    }

    private sealed interface LocationsLookup {
        data object Missing : LocationsLookup
        data object Empty : LocationsLookup
        class Verify(
            val artifact: ArtifactRow,
            val section: SectionRow,
            val directory: File,
            val release: () -> Unit
        ) : LocationsLookup
    }

    private suspend fun <T> readDatabase(read: (SQLiteDatabase) -> T): T = withContext(Dispatchers.IO) {
        try {
            val db = openDatabase()
            synchronized(readersLock) { read(db) }
        } catch (failure: SQLiteException) {
            throw IOException("Reference index unavailable", failure)
        }
    }

    private suspend fun <T> writeDatabase(write: (SQLiteDatabase) -> T): T = withContext(Dispatchers.IO) {
        try {
            val db = openDatabase()
            locked { synchronized(readersLock) { write(db) } }
        } catch (failure: SQLiteException) {
            throw IOException("Reference index unavailable", failure)
        }
    }

    override suspend fun install(document: ReferenceDocumentArtifact, body: File, onPhase: (ReferenceInstallPhase) -> Unit): ReferenceOpenMode =
        withContext(Dispatchers.IO) {
            val index = document.identity
            validateIdentity(index)
            val checkActive = currentCoroutineContext()::ensureActive
            val mode = when {
                document.availability == "external_only" || document.format == "legacy_doc_zip" -> ReferenceOpenMode.ExternalOnly
                document.format == "pdf" -> ReferenceOpenMode.Pdf
                document.format in setOf("rfc_html", "rfc_txt", "3gpp_docx_zip") -> ReferenceOpenMode.Sections
                else -> throw IOException("Unsupported reference source format")
            }
            if (!BODY_NAME.matches(body.name) || body.length() != document.download.contentBytes.toLong()) {
                throw IOException("Invalid reference body file")
            }
            val db = openDatabase()
            staging.open().use { stage ->
                val staged = File(stage.directory, "artifact")
                val raw = File(staged, "raw/${body.name}")
                Files.createDirectories(raw.parentFile!!.toPath())
                if (hashFile(body, checkActive, raw) != index.artifactSha256) throw IOException("Staged reference body changed")
                locked {
                    checkActive()
                    ready(db, index)?.mode ?: publish(db, document, raw, staged, mode, checkActive, onPhase)
                }
            }
        }

    private fun publish(
        db: SQLiteDatabase,
        document: ReferenceDocumentArtifact,
        raw: File,
        staged: File,
        mode: ReferenceOpenMode,
        checkActive: () -> Unit,
        onPhase: (ReferenceInstallPhase) -> Unit
    ): ReferenceOpenMode {
        val index = document.identity
        val attempt = UUID.randomUUID().toString()
        val final = artifactDirectory(index, attempt)
        val previous = artifactRow(db, index)
        db.replaceOrThrow("installation_jobs", null, ContentValues().apply {
            putIndex(index)
            put("install_id", attempt)
            put("state", "installing")
            put("updated_at", System.currentTimeMillis())
        })
        var renamed = false
        try {
            db.referenceTransaction(commitLock = readersLock) {
                previous?.let { db.delete("document_artifacts", "id = ?", arrayOf(it.id.toString())) }
                val artifact = ArtifactRow(0, attempt, document.format, mode, raw.name, raw.length(), 0, true,
                    mode == ReferenceOpenMode.Sections, ReferenceJson.encode(document.record()))
                val id = db.insertOrThrow("document_artifacts", null, ContentValues().apply {
                    putIndex(index)
                    put("install_id", attempt)
                    put("source_format", artifact.format)
                    put("open_mode", mode.name)
                    put("body_name", artifact.bodyName)
                    put("body_bytes", artifact.bodyBytes)
                    put("section_count", 0)
                    put("sections_present", artifact.sectionsPresent)
                    put("descriptor", artifact.descriptor)
                })
                var sectionCount = 0
                if (mode == ReferenceOpenMode.Sections) {
                    if (document.format == "3gpp_docx_zip") onPhase(ReferenceInstallPhase.Slicing)
                    else onPhase(ReferenceInstallPhase.Installing)
                    val emit: (ReferenceSection, CharSequence) -> Unit = { section, text ->
                        checkActive()
                        indexSection(db, id, staged, section, text, checkActive)
                        sectionCount++
                    }
                    if (document.format == "3gpp_docx_zip") DocxSectionSlicer().slice(raw, staged, checkActive, emit)
                    else RfcSectionSlicer().slice(raw, document.format, staged, checkActive, emit)
                    if (sectionCount == 0) throw IOException("No offline sections were generated")
                }
                onPhase(ReferenceInstallPhase.Installing)
                db.update("document_artifacts", ContentValues().apply { put("section_count", sectionCount) }, "id = ?", arrayOf(id.toString()))
                val complete = artifact.copy(id = id, sectionCount = sectionCount)
                FileOutputStream(File(staged, "manifest.json")).use { stream ->
                    stream.write(manifest(index, complete).toByteArray(Charsets.UTF_8))
                    stream.fd.sync()
                }
                Files.createDirectories(final.parentFile!!.toPath())
                checkActive()
                Files.move(staged.toPath(), final.toPath(), ATOMIC_MOVE)
                renamed = true
                updateJob(db, attempt, "ready")
            }
        } catch (failure: Exception) {
            if (renamed && runCatching { artifactRow(db, index)?.installId != attempt }.getOrDefault(false)) {
                runCatching { deleteReferenceTree(final.toPath()) }.exceptionOrNull()?.let(failure::addSuppressed)
            }
            val state = if (failure is CancellationException) "cancelled" else "failed"
            runCatching { updateJob(db, attempt, state) }.exceptionOrNull()?.let(failure::addSuppressed)
            throw failure
        }
        previous?.let {
            verifiedBodies.remove(it.installId)
            checkedSectionCounts.remove(it.installId)
            tcpHeaders.remove(it.installId)
            synchronized(readersLock) {
                val directory = artifactDirectory(index, it.installId)
                retiredDirectories.add(directory)
                runCatching { pruneRetired(directory) }.onFailure { recovered = false }
            }
        }
        updates.update { it + 1 }
        return mode
    }

    private fun indexSection(db: SQLiteDatabase, artifact: Long, staged: File, section: ReferenceSection, text: CharSequence,
        checkActive: () -> Unit) {
        val id = db.insertOrThrow("document_sections", null, ContentValues().apply {
            put("artifact_id", artifact)
            put("file_key", section.id)
            put("section_id", section.sectionId)
            put("title", section.title)
            put("level", section.level)
            put("ordinal", section.ordinal)
            put("html_sha256", hashFile(File(staged, "sections/${section.htmlName}"), checkActive))
            put("text_sha256", hashFile(File(staged, "sections/${section.textName}"), checkActive))
        })
        db.execSQL("INSERT INTO document_fts(rowid, text) VALUES (?, ?)", arrayOf(id, text.toString()))
        for (position in section.positions) {
            db.insertOrThrow("document_locations", null, ContentValues().apply {
                put("section", id)
                put("kind", position.kind)
                put("anchor", position.anchor)
                put("table_id", position.tableId)
                put("text_sha256", position.normalizedTextHash)
            })
        }
    }

    private fun openDatabase(): SQLiteDatabase = try {
        if (!recovered) locked {
            if (!recovered) {
                staging.recover()
                val db = database.writableDatabase
                for ((alias, term) in DEFAULT_ALIASES) db.execSQL(
                    "INSERT OR IGNORE INTO term_aliases(locale, alias, term) VALUES ('zh', ?, ?)", arrayOf(alias, term))
                recoverFiles(db)
                db.execSQL("UPDATE installation_jobs SET state = 'interrupted', updated_at = ? WHERE state = 'installing'",
                    arrayOf(System.currentTimeMillis()))
                recovered = true
            }
        }
        database.writableDatabase
    } catch (failure: SQLiteException) {
        throw IOException("Reference database unavailable", failure)
    }

    private fun recoverFiles(db: SQLiteDatabase) {
        val referenced = HashMap<Pair<String, String>, Pair<Boolean, Boolean>>()
        db.rawQuery("SELECT artifact_sha256, install_id, body_present, sections_present FROM document_artifacts", null).use { rows ->
            while (rows.moveToNext()) referenced[rows.getString(0) to rows.getString(1)] = (rows.getInt(2) == 1) to (rows.getInt(3) == 1)
        }
        if (!artifacts.isDirectory) return
        Files.newDirectoryStream(artifacts.toPath()).use { bodies ->
            for (body in bodies) {
                val hash = body.fileName.toString()
                if (!REFERENCE_SHA256.matches(hash) || !Files.isDirectory(body, NOFOLLOW_LINKS)) continue
                Files.newDirectoryStream(body).use { installs ->
                    for (candidate in installs) {
                        val attempt = candidate.fileName.toString()
                        if (!INSTALL_ID.matches(attempt)) continue
                        synchronized(readersLock) {
                            val directory = candidate.toFile()
                            val parts = referenced[hash to attempt]
                            if (parts == null) {
                                retiredDirectories.add(directory)
                                pruneRetired(directory)
                            } else if (directory.canonicalPath !in activeReaders) {
                                pruneParts(directory, parts.first, parts.second)
                            }
                        }
                    }
                }
            }
        }
    }

    private fun pruneParts(directory: File, keepBody: Boolean, keepSections: Boolean) {
        if (!keepBody && !keepSections) {
            deleteReferenceTree(directory.toPath())
        } else {
            if (!keepBody) deleteReferenceTree(File(directory, "raw").toPath())
            if (!keepSections) {
                deleteReferenceTree(File(directory, "sections").toPath())
                deleteReferenceTree(File(directory, "media").toPath())
            }
        }
    }

    private fun pruneRetired(directory: File) {
        if (directory.canonicalPath in activeReaders) return
        deleteReferenceTree(directory.toPath())
        retiredDirectories.remove(directory)
    }

    private suspend fun cleanRetired(directory: File) {
        if (directory !in retiredDirectories) return
        withContext(NonCancellable + Dispatchers.IO) {
            runCatching { locked { synchronized(readersLock) { pruneRetired(directory) } } }
                .onFailure { recovered = false }
        }
    }

    private fun committed(db: SQLiteDatabase, index: ReferenceIndexIdentity): ArtifactRow? {
        validateIdentity(index)
        return artifactRow(db, index)?.takeIf { (it.bodyPresent || it.sectionsPresent) && hasManifest(index, it) }
    }

    private fun ready(db: SQLiteDatabase, index: ReferenceIndexIdentity): ArtifactRow? =
        committed(db, index)?.takeIf {
            verifiedSource(index, it) != null && (it.mode != ReferenceOpenMode.Sections || hasSections(db, index, it))
        }

    private fun readableMetadata(db: SQLiteDatabase, index: ReferenceIndexIdentity): ArtifactRow? =
        committed(db, index)?.takeIf {
            if (it.mode == ReferenceOpenMode.Sections) hasSections(db, index, it) else it.bodyPresent
        }

    private fun readable(db: SQLiteDatabase, index: ReferenceIndexIdentity): ArtifactRow? =
        readableMetadata(db, index)?.takeIf { !it.bodyPresent || verifiedSource(index, it) != null }

    private fun hasManifest(index: ReferenceIndexIdentity, row: ArtifactRow): Boolean {
        if (!INSTALL_ID.matches(row.installId) || !BODY_NAME.matches(row.bodyName)) return false
        val marker = File(artifactDirectory(index, row.installId), "manifest.json")
        return try {
            Files.isRegularFile(marker.toPath(), NOFOLLOW_LINKS) && marker.length() in 1..4096 && marker.readText() == manifest(index, row)
        } catch (_: IOException) {
            false
        }
    }

    private fun hasSections(db: SQLiteDatabase, index: ReferenceIndexIdentity, row: ArtifactRow): Boolean {
        if (!row.sectionsPresent || row.sectionCount <= 0 || !File(artifactDirectory(index, row.installId), "sections").isDirectory) return false
        if (row.installId in checkedSectionCounts) return true
        val count = db.rawQuery("SELECT COUNT(*) FROM document_sections WHERE artifact_id = ?", arrayOf(row.id.toString()))
            .use { check(it.moveToFirst()); it.getInt(0) }
        if (count != row.sectionCount) return false
        checkedSectionCounts.add(row.installId)
        return true
    }

    private fun verifiedSource(
        index: ReferenceIndexIdentity,
        row: ArtifactRow,
        checkActive: () -> Unit = {}
    ): File? {
        if (!row.bodyPresent) return null
        val body = File(artifactDirectory(index, row.installId), "raw/${row.bodyName}")
        if (!Files.isRegularFile(body.toPath(), NOFOLLOW_LINKS) || body.length() != row.bodyBytes) return null
        return try {
            val modified = body.lastModified()
            if (verifiedBodies[row.installId] != modified) {
                if (hashFile(body, checkActive) != index.artifactSha256) return null
                verifiedBodies[row.installId] = modified
            }
            body
        } catch (_: IOException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    private fun sectionFiles(
        index: ReferenceIndexIdentity,
        artifact: ArtifactRow,
        row: SectionRow,
        checkActive: () -> Unit = {}
    ): InstalledReferenceSection? {
        if (!REFERENCE_READER_KEY.matches(row.fileKey)) return null
        val dir = File(artifactDirectory(index, artifact.installId), "sections")
        val html = File(dir, "${row.fileKey}.html")
        val text = File(dir, "${row.fileKey}.txt")
        return try {
            if (!Files.isRegularFile(html.toPath(), NOFOLLOW_LINKS) || !Files.isRegularFile(text.toPath(), NOFOLLOW_LINKS) ||
                hashFile(html, checkActive) != row.htmlSha256 || hashFile(text, checkActive) != row.textSha256
            ) null else InstalledReferenceSection(row.title, html, text)
        } catch (_: IOException) {
            null
        }
    }

    private fun artifactRow(db: SQLiteDatabase, index: ReferenceIndexIdentity): ArtifactRow? = db.rawQuery(
        "SELECT $ARTIFACT_COLUMNS FROM document_artifacts WHERE $IDENTITY_SQL", index.args()
    ).use { row -> if (row.moveToFirst()) row.artifactAt(0) else null }

    private fun Cursor.artifactAt(start: Int) = ArtifactRow(getLong(start), getString(start + 1), getString(start + 2),
        ReferenceOpenMode.valueOf(getString(start + 3)), getString(start + 4), getLong(start + 5), getInt(start + 6),
        getInt(start + 7) == 1, getInt(start + 8) == 1, getString(start + 9))

    private fun Cursor.indexAt(start: Int) = ReferenceIndexIdentity(getString(start), getString(start + 1), getLong(start + 2))

    private fun ReferenceIndexIdentity.args() = arrayOf(editionId, artifactSha256, indexRevision.toString())

    private fun sectionRows(db: SQLiteDatabase, artifact: Long, column: String, key: String): List<SectionRow> = db.rawQuery(
        "SELECT id, file_key, title, html_sha256, text_sha256 FROM document_sections WHERE artifact_id = ? AND $column = ? LIMIT 2",
        arrayOf(artifact.toString(), key)
    ).use { rows ->
        buildList {
            while (rows.moveToNext()) add(SectionRow(rows.getLong(0), rows.getString(1), rows.getString(2), rows.getString(3), rows.getString(4)))
        }
    }

    private fun updateJob(db: SQLiteDatabase, attempt: String, state: String) {
        db.execSQL("UPDATE installation_jobs SET state = ?, updated_at = ? WHERE install_id = ?", arrayOf(state, System.currentTimeMillis(), attempt))
    }

    private fun artifactDirectory(index: ReferenceIndexIdentity, attempt: String) = File(File(artifacts, index.artifactSha256), attempt)

    private fun manifest(index: ReferenceIndexIdentity, row: ArtifactRow): String = ReferenceJson.encode(mapOf(
        "schemaVersion" to 1L, "state" to "ready", "installId" to row.installId, "editionId" to index.editionId,
        "artifactSha256" to index.artifactSha256, "indexRevision" to index.indexRevision, "sourceFormat" to row.format,
        "openMode" to row.mode.name, "bodyName" to row.bodyName, "bodyBytes" to row.bodyBytes, "sectionCount" to row.sectionCount.toLong()
    ))

    private fun ContentValues.putIndex(index: ReferenceIndexIdentity) {
        put("edition_id", index.editionId)
        put("artifact_sha256", index.artifactSha256)
        put("index_revision", index.indexRevision)
    }

    private fun validateIdentity(index: ReferenceIndexIdentity) {
        if (index.editionId.isBlank() || index.editionId.length > 256 || index.indexRevision <= 0 ||
            !REFERENCE_SHA256.matches(index.artifactSha256)
        ) throw IOException("Invalid reference index identity")
    }

    private fun <T> locked(action: () -> T): T = synchronized(processWriteLock) {
        Files.createDirectories(root.toPath())
        if (!Files.isDirectory(root.toPath(), NOFOLLOW_LINKS)) throw IOException("Invalid reference storage root")
        FileChannel.open(File(root, ".install.lock").toPath(), CREATE, WRITE).use { channel ->
            channel.lock().use { action() }
        }
    }

    override fun close() = database.close()

    private data class ArtifactRow(val id: Long, val installId: String, val format: String, val mode: ReferenceOpenMode,
        val bodyName: String, val bodyBytes: Long, val sectionCount: Int, val bodyPresent: Boolean,
        val sectionsPresent: Boolean, val descriptor: String?) {
        fun document(index: ReferenceIndexIdentity): ReferenceDocumentArtifact? = descriptor
            ?.let { raw -> runCatching { ReferenceDocumentArtifact.from(ReferenceJson.decode(raw.toByteArray()).objectValue()) }.getOrNull() }
            ?.takeIf { it.identity == index }
    }

    private data class SectionRow(val id: Long, val fileKey: String, val title: String, val htmlSha256: String, val textSha256: String)

    private companion object {
        val processWriteLock = Any()
        val readersLock = Any()
        val activeReaders = mutableMapOf<String, Int>()
        val retiredDirectories = ConcurrentHashMap.newKeySet<File>()
        val INSTALL_ID = Regex("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
        val BODY_NAME = Regex("source\\.(?:html|txt|pdf|docx|doc)")
        val SUPPORTED_LOCATIONS = setOf("section", "paragraph", "table", "figure", "bitfield")
        const val IDENTITY_SQL = "edition_id = ? AND artifact_sha256 = ? AND index_revision = ?"
        const val ARTIFACT_COLUMNS = "id, install_id, source_format, open_mode, body_name, body_bytes, section_count, " +
            "body_present, sections_present, descriptor"
        val DEFAULT_ALIASES = mapOf(
            "窗口" to "window", "源端口" to "source port", "目的端口" to "destination port",
            "序号" to "sequence number", "确认号" to "acknowledgment number", "校验和" to "checksum",
            "注册请求" to "registration request", "切片" to "S-NSSAI", "原因值" to "cause",
            "会话标识" to "PDU session identity"
        )
    }
}

private fun hashFile(file: File, checkActive: () -> Unit, copyTo: File? = null): String {
    val digest = MessageDigest.getInstance("SHA-256")
    file.inputStream().use { input ->
        copyTo?.let { FileOutputStream(it) }.use { output ->
            val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
            while (true) {
                checkActive()
                val count = input.read(buffer)
                if (count < 0) break
                output?.write(buffer, 0, count)
                digest.update(buffer, 0, count)
            }
            output?.fd?.sync()
        }
    }
    return digest.finishSha256()
}
