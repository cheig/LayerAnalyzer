package com.example.layanalyzer.capture.cellular

internal enum class CoverageDirection { Uplink, Downlink, ByChannel, Unknown }
internal enum class CoverageVerification { Unknown, SyntheticPass }

internal data class CoverageReference(
    val scope: String,
    val app: CoverageVerification,
    val desktop: CoverageVerification
)

/** Supported layout is a parser property, not a claim about any modem or session. */
internal data class CellularLogCoverage(
    val item: CellularFullItem,
    val code: Int,
    val layoutVersion: Int,
    val direction: CoverageDirection,
    val channels: String,
    val reference: CoverageReference? = null
) {
    val linkTypes get() = if (item == CellularFullItem.Lte) listOf(101, 252) else listOf(252)
}

internal object CellularCoverageCatalog {
    const val VERSION = 1

    // Only the sample scopes verified in roadmap §5.1, not a family- or device-wide verdict.
    private fun synthetic(scope: String) = CoverageReference(scope,
        CoverageVerification.SyntheticPass, CoverageVerification.SyntheticPass)

    val rows = listOf(
        CellularLogCoverage(CellularFullItem.Lte, 0xb0c0, 30, CoverageDirection.ByChannel,
            "BCCH-BCH, BCCH-DL-SCH, PCCH, DL-CCCH, DL-DCCH, UL-CCCH, UL-DCCH",
            synthetic("BCCH-BCH / MIB")),
        CellularLogCoverage(CellularFullItem.Eps, 0xb0e2, 1, CoverageDirection.Downlink, "ESM", synthetic("ESM 0xD9")),
        CellularLogCoverage(CellularFullItem.Eps, 0xb0e3, 1, CoverageDirection.Uplink, "ESM"),
        CellularLogCoverage(CellularFullItem.Eps, 0xb0ec, 1, CoverageDirection.Downlink, "EMM"),
        CellularLogCoverage(CellularFullItem.Eps, 0xb0ed, 1, CoverageDirection.Uplink, "EMM"),
        CellularLogCoverage(CellularFullItem.Ims, 0x156e, 1, CoverageDirection.Unknown, "SIP", synthetic("INVITE")),
        CellularLogCoverage(CellularFullItem.Nr, 0xb821, 23, CoverageDirection.ByChannel,
            "BCCH-BCH, BCCH-DL-SCH, DL-CCCH, DL-DCCH, MCCH, PCCH, UL-CCCH, UL-CCCH1, UL-DCCH",
            synthetic("BCCH-BCH / MIB")),
        CellularLogCoverage(CellularFullItem.FiveGs, 0xb800, 1, CoverageDirection.Downlink, "5GSM"),
        CellularLogCoverage(CellularFullItem.FiveGs, 0xb801, 1, CoverageDirection.Uplink, "5GSM"),
        CellularLogCoverage(CellularFullItem.FiveGs, 0xb80a, 1, CoverageDirection.Downlink, "5GMM"),
        CellularLogCoverage(CellularFullItem.FiveGs, 0xb80b, 1, CoverageDirection.Uplink, "5GMM", synthetic("5GMM 0x43"))
    )
    val byCode = rows.associateBy { it.code }
}

internal enum class CoverageSubscription { Unknown, NotAttempted, Subscribed, Failed, NotSelected }

internal data class CellularCoverageRow(
    val definition: CellularLogCoverage,
    val subscription: CoverageSubscription,
    val subscriptionResult: Int?,
    val targetReceived: Long?,
    val archived: Long?,
    /** Null until an index is committed and checked, even when zero records were saved. */
    val conversion: Map<RawRecordStatus, Long>?
)

internal data class CellularArchiveCoverage(
    val backend: Int,
    val rows: List<CellularCoverageRow>,
    val conversionState: String,
    val parserVersion: String?,
    val committedLinkType: Int?,
    val sources: List<RawSourceCoverage> = emptyList(),
    val schemaVersion: Int = 3,
    val recordCount: Long? = null,
    val undecodedRecords: Long? = null
) {
    // Manifest v3 contains neither device identity/RAT nor per-session validation evidence.
    val appVerification get() = CoverageVerification.Unknown
    val desktopVerification get() = CoverageVerification.Unknown
}

internal data class RawSourceCoverage(
    val source: RawSubscriptionSnapshot,
    val subscription: RawSourceSubscriptionResult?,
    val targetReceived: Long?,
    val archived: Long?,
    val recordStatuses: Map<String, Long>?,
    val contentStatuses: Map<String, Map<RawRecordStatus, Long>>?,
    val convertedRecords: Long? = null,
    val frameCount: Long? = null
)

internal fun cellularCoverageRows(
    items: List<CellularFullItem>,
    subscriptions: List<FullSubscription>?,
    received: FullCounters? = null,
    archived: Map<Int, Long>? = null,
    conversion: Map<Int, Map<RawRecordStatus, Long>>? = null
): List<CellularCoverageRow> {
    val subscriptionsByCode = subscriptions.orEmpty().associateBy { it.code }
    val countersByCode = received?.byCode.orEmpty().associateBy { it.code }
    return CellularCoverageCatalog.rows.map { definition ->
        val code = definition.code
        val selected = definition.item in items
        val subscription = subscriptionsByCode[code]
        val state = when {
            !selected -> CoverageSubscription.NotSelected
            subscription?.status == 0 -> CoverageSubscription.NotAttempted
            subscription?.status == 1 -> CoverageSubscription.Subscribed
            subscription?.status == 2 -> CoverageSubscription.Failed
            else -> CoverageSubscription.Unknown
        }
        CellularCoverageRow(definition, state, subscription?.result, countersByCode[code]?.targetReceived,
            archived?.let { if (selected) it[code] ?: 0L else null },
            conversion?.let { if (selected) it[code].orEmpty() else null })
    }
}
