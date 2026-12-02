package com.example.layanalyzer.capture.cellular

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Application-scoped display state survives navigation while capture continues. */
internal object CellularLiveCapture {
    private val mutable = MutableStateFlow(CellularLiveState())
    val state = mutable.asStateFlow()
    private var generation = 0L
    private var session: CellularLiveSession? = null

    @Synchronized fun reset() {
        generation++
        session?.cancel()
        session = null
        mutable.value = CellularLiveState()
    }

    @Synchronized fun start(
        context: Context,
        captureId: String,
        clock: RawClock,
        snapshots: List<RawSubscriptionSnapshot>? = null
    ) {
        reset()
        val revision = generation
        val app = context.applicationContext
        session = CellularLiveSession(captureId, clock,
            decoderFactory = { CellularLiveDecoderClient(app) },
            publish = { value -> synchronized(this) {
                if (generation == revision) mutable.value = value
            } }, snapshots = snapshots)
    }

    @Synchronized fun offer(record: FullLogRecord) { session?.offer(record) }
    @Synchronized fun finish() { session?.finish() }
}
