package com.example.layanalyzer

import android.content.Context
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.capture.cellular.*
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Run save and verify in separate instrumentation processes. Only protocol preferences are touched. */
class CellularSelectionProcessRestartTest {
    @Test fun preferencesSurviveProcessRestartWithoutRestoringConsent() {
        val phase = InstrumentationRegistry.getArguments().getString("CELLULAR_SELECTION_RESTART_PHASE")
        assumeTrue(phase in setOf("save", "verify"))
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val preferences = context.getSharedPreferences("cellular_full_selection", Context.MODE_PRIVATE)
        val backup = context.getSharedPreferences("cellular_selection_restart_qa", Context.MODE_PRIVATE)
        val store = CellularFullSelectionStore(SharedPreferencesCellularSelection(context))
        val chosen = setOf(CellularFullItem.Eps, CellularFullItem.Ims, CellularFullItem.Nr)
        if (phase == "save") {
            check(!backup.getBoolean("pending", false))
            val original = preferences.getStringSet("selected_ids", null)?.toSet()
            val originalSources = preferences.getStringSet(CellularSubscriptionPreferenceKeys.IDS, null)?.toSet()
            check(backup.edit().putBoolean("pending", true).putBoolean("existed", original != null)
                .putStringSet("original", original ?: emptySet()).putInt("pid", android.os.Process.myPid())
                .putBoolean("sources_existed", originalSources != null).putStringSet("original_sources", originalSources ?: emptySet())
                .putBoolean("source_version_existed", preferences.contains(CellularSubscriptionPreferenceKeys.VERSION))
                .putInt("original_source_version", preferences.getInt(CellularSubscriptionPreferenceKeys.VERSION, 0)).commit())
            store.save(chosen)
            // Commit on this same preferences object flushes the preceding asynchronous apply.
            check(preferences.edit().commit())
            assertEquals(chosen, store.load())
        } else {
            check(backup.getBoolean("pending", false))
            try {
                assertNotEquals(backup.getInt("pid", 0), android.os.Process.myPid())
                assertEquals(chosen, store.load())
                assertEquals(CellularSubscriptionSelection.fromLegacyIds(chosen.map { it.id }).subscriptionIds,
                    CellularSubscriptionSelectionStore(SharedPreferencesCellularSelection(context)).load().subscriptionIds)
                assertFalse(CellularFullCapture.progress.value.phase.active)
                assertNull(CellularFullCapture.consent.consume("not-an-authorized-session"))
            } finally {
                val edit = preferences.edit()
                if (backup.getBoolean("existed", false)) edit.putStringSet("selected_ids", backup.getStringSet("original", emptySet())!!.toSet())
                else edit.remove("selected_ids")
                if (backup.getBoolean("sources_existed", false)) edit.putStringSet(CellularSubscriptionPreferenceKeys.IDS,
                    backup.getStringSet("original_sources", emptySet())!!.toSet())
                else edit.remove(CellularSubscriptionPreferenceKeys.IDS)
                if (backup.getBoolean("source_version_existed", false)) edit.putInt(CellularSubscriptionPreferenceKeys.VERSION,
                    backup.getInt("original_source_version", 0))
                else edit.remove(CellularSubscriptionPreferenceKeys.VERSION)
                check(edit.commit())
                check(backup.edit().clear().commit())
            }
        }
    }
}
