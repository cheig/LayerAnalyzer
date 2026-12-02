package com.example.layanalyzer.data

import com.example.layanalyzer.capture.cellular.CellularRawLimits
import com.example.layanalyzer.capture.cellular.RawFailure
import com.example.layanalyzer.capture.cellular.rawRequire
import java.io.File
import java.io.FilterInputStream
import java.io.InputStream
import java.io.InputStreamReader
import java.nio.charset.CodingErrorAction
import java.util.zip.GZIPInputStream

// Bound expanded input independently of the on-disk quota, including imported archives.
internal const val CELLULAR_STRUCTURED_MAX_BYTES = 4 * CellularRawLimits.SESSION
internal const val CELLULAR_STRUCTURED_MAX_ROW = 8 * 1024 * 1024

/** One budget per validation pass, shared by every compressed or legacy plain artifact. */
internal class CellularStructuredBudget(limit: Long = CELLULAR_STRUCTURED_MAX_BYTES) {
    init { require(limit >= 0) }
    private var remaining = limit

    // Probe at most one byte past the budget to distinguish exact EOF from overflow.
    fun readSize(requested: Int): Int = if (remaining >= requested) requested else (remaining + 1).toInt()

    fun charge(bytes: Int) {
        rawRequire(bytes <= remaining, RawFailure.Quota)
        remaining -= bytes
    }
}

internal fun File.cellularStructuredReader(
    budget: CellularStructuredBudget = CellularStructuredBudget(), cancelled: () -> Boolean = { false }
) = InputStreamReader(boundedCellularStructuredInput(
    inputStream(), name.endsWith(".gz"), budget, cancelled
), Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
    .onUnmappableCharacter(CodingErrorAction.REPORT)).buffered()

internal fun boundedCellularStructuredInput(
    input: InputStream, compressed: Boolean,
    budget: CellularStructuredBudget = CellularStructuredBudget(), cancelled: () -> Boolean = { false }
): InputStream {
    val expanded = try {
        checkTransferCancelled(cancelled)
        if (compressed) GZIPInputStream(input, 32 * 1024) else input
    } catch (error: Exception) {
        try { input.close() } catch (closeError: Exception) { error.addSuppressed(closeError) }
        throw error
    }
    return object : FilterInputStream(expanded) {
        override fun read(): Int {
            checkTransferCancelled(cancelled)
            return `in`.read().also { if (it >= 0) budget.charge(1) }
        }
        override fun read(bytes: ByteArray, offset: Int, length: Int): Int {
            if (offset < 0 || length < 0 || offset > bytes.size - length) throw IndexOutOfBoundsException()
            checkTransferCancelled(cancelled)
            if (length == 0) return 0
            return `in`.read(bytes, offset, budget.readSize(length)).also { if (it > 0) budget.charge(it) }
        }
    }
}
