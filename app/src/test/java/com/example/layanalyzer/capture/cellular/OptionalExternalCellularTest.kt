package com.example.layanalyzer.capture.cellular

/**
 * Marker interface for JVM tests that depend on optional host tools (desktop TShark,
 * external C fake binaries, private authorized samples, load flags, or symlink privileges).
 * Excluded by default so CI's required zero-skip JUnit gate runs deterministically.
 */
interface OptionalExternalCellularTest
