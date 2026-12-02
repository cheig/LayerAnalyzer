package com.example.layanalyzer.capture

/** Process-local, held by the worker until cleanup, not by an Activity or a notification. */
internal object CaptureOwnership {
    private var current: Any? = null
    @Synchronized fun acquire(owner: Any): Boolean {
        if (current != null) return false
        current = owner
        return true
    }
    @Synchronized fun release(owner: Any) {
        if (current === owner) current = null
    }
}
