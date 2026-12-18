package com.example.layanalyzer.ui.components

import android.content.Context
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import com.example.layanalyzer.LayerAnalyzerApplication
import com.example.layanalyzer.data.reference.runtime.ReferenceDocumentArtifact
import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import com.example.layanalyzer.data.reference.storage.ReferenceBookmark
import com.example.layanalyzer.ui.theme.LayerAnalyzerTheme

internal data class ReferenceReaderRequest(
    val identity: ReferenceIndexIdentity,
    val title: String,
    val version: String,
    val sectionId: String? = null,
    val sectionTitle: String? = null,
    val fileKey: String? = null,
    val anchor: String? = null,
    val pageIndex: Int? = null,
    val expectedSliceSha256: String? = null,
    val fieldLink: String = ""
) {
    constructor(
        document: ReferenceDocumentArtifact,
        sectionId: String? = null,
        sectionTitle: String? = null,
        fileKey: String? = null,
        anchor: String? = null,
        pageIndex: Int? = null
    ) : this(document.identity, document.title, document.version, sectionId, sectionTitle, fileKey, anchor, pageIndex)
}

internal class ProtocolDocumentActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val request = intent.readerRequest() ?: run { finish(); return }
        val app = application as LayerAnalyzerApplication
        setContent {
            LayerAnalyzerTheme {
                ProtocolDocumentScreen(app.protocolReferenceDocuments, request, onClose = ::finish,
                    repository = app.protocolReferenceCatalog, downloads = app.protocolReferenceDownloads)
            }
        }
    }

    companion object {
        fun intent(context: Context, request: ReferenceReaderRequest) =
            Intent(context, ProtocolDocumentActivity::class.java)
                .putExtra("edition", request.identity.editionId)
                .putExtra("sha256", request.identity.artifactSha256)
                .putExtra("revision", request.identity.indexRevision)
                .putExtra("title", request.title)
                .putExtra("version", request.version)
                .putExtra("section", request.sectionId)
                .putExtra("sectionTitle", request.sectionTitle)
                .putExtra("fileKey", request.fileKey)
                .putExtra("anchor", request.anchor)
                .putExtra("page", request.pageIndex ?: -1)
                .putExtra("sliceSha256", request.expectedSliceSha256)
                .putExtra("fieldLink", request.fieldLink)

        fun open(context: Context, request: ReferenceReaderRequest) = context.startActivity(intent(context, request))
    }
}

internal fun ReferenceBookmark.readerRequest() = ReferenceReaderRequest(identity, title, version,
    position.sectionId, position.sectionTitle, position.fileKey, position.anchor, position.pageIndex)

internal fun Intent.readerRequest(): ReferenceReaderRequest? {
    val edition = getStringExtra("edition") ?: return null
    val hash = getStringExtra("sha256") ?: return null
    val revision = getLongExtra("revision", 0L)
    return ReferenceReaderRequest(ReferenceIndexIdentity(edition, hash, revision),
        getStringExtra("title").orEmpty(), getStringExtra("version").orEmpty(), getStringExtra("section"),
        getStringExtra("sectionTitle"), getStringExtra("fileKey"), getStringExtra("anchor"),
        getIntExtra("page", -1).takeIf { it >= 0 }, getStringExtra("sliceSha256"), getStringExtra("fieldLink").orEmpty())
}
