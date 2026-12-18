package com.example.layanalyzer.ui.components

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.widget.Toast
import androidx.core.content.FileProvider
import com.example.layanalyzer.R
import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import com.example.layanalyzer.data.reference.storage.ReferenceDocumentStore
import java.io.File
import java.io.IOException

internal fun referenceOriginalIntent(context: Context, source: File): Intent {
    require(source.nameWithoutExtension == "source" && source.parentFile?.name == "raw")
    val type = when (source.extension) {
        "html" -> "text/html"
        "txt" -> "text/plain"
        "pdf" -> "application/pdf"
        "doc" -> "application/msword"
        "docx" -> "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        else -> throw IOException("Unsupported reference original")
    }
    val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", source)
    return Intent(Intent.ACTION_VIEW).setDataAndType(uri, type).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
}

internal suspend fun openReferenceOriginal(context: Context, store: ReferenceDocumentStore, index: ReferenceIndexIdentity) {
    val opened = try {
        store.withSource(index) { source ->
            context.startActivity(referenceOriginalIntent(context, source))
            true
        } == true
    } catch (_: ActivityNotFoundException) {
        false
    } catch (_: IOException) {
        false
    } catch (_: SecurityException) {
        false
    }
    if (!opened) Toast.makeText(context, R.string.reference_original_unavailable, Toast.LENGTH_SHORT).show()
}
