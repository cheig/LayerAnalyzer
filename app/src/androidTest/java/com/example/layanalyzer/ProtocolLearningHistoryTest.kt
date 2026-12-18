package com.example.layanalyzer

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.layanalyzer.ai.reference.DocumentCitation
import com.example.layanalyzer.ai.reference.LearningCitationWarning
import com.example.layanalyzer.ai.reference.LearningEdition
import com.example.layanalyzer.ai.reference.LearningSourceScope
import com.example.layanalyzer.ai.reference.ProtocolLearningHistory
import com.example.layanalyzer.ai.reference.ProtocolLearningTurn
import com.example.layanalyzer.ai.reference.ValidatedLearningAnswer
import com.example.layanalyzer.data.reference.runtime.ReferenceIndexIdentity
import com.example.layanalyzer.model.AgentPrivacyMode
import com.example.layanalyzer.model.FieldReferenceContext
import com.example.layanalyzer.model.FieldReferenceSource
import com.example.layanalyzer.model.NativeReferenceIdentity
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ProtocolLearningHistoryTest {
    private val field = FieldReferenceContext("tcp.window_size_value", "Window", "FT_UINT16", false, "tcp",
        listOf("tcp", "tcp.window_size_value"), listOf("tcp"), emptyList(), "0.2.1",
        FieldReferenceSource.Frame(4, 2, 3), NativeReferenceIdentity("5.0.0", "test"))
    private val oldIndex = ReferenceIndexIdentity("edition-1", "a".repeat(64), 1)
    private val newIndex = ReferenceIndexIdentity("edition-2", "b".repeat(64), 3)

    @Test
    fun reopeningKeepsEachAnswerAndTheSelectedEditionThroughAnInterruptedWrite() = withDirectory { directory ->
        val store = ProtocolLearningHistory(directory)
        val initial = store.load(field)
        val old = turn("first", oldIndex)
        assertNotNull(store.append(field, initial.generation, old))
        assertNotNull(store.rememberEdition(field, initial.generation, newIndex))
        val nextField = field.copy(sourceReference = FieldReferenceSource.Frame(5, 2, 3))
        val next = turn("second", newIndex)
        assertNotNull(store.append(nextField, initial.generation, next))
        val file = checkNotNull(directory.listFiles()).single()
        File("${file.path}.new").writeText("interrupted record")
        val reopened = ProtocolLearningHistory(directory).load(field)
        assertEquals(newIndex, reopened.selected)
        assertEquals(listOf(old, next), reopened.turns.map { it.turn })
        assertEquals(listOf(field, nextField), reopened.turns.map { it.field })
        assertEquals(oldIndex, reopened.turns.first().turn.answer.citations.single().index)
        assertFalse("interrupted record" in file.readText())
    }

    @Test
    fun concurrentCompletionAndClearDoNotRestoreDeletedTurns() = withDirectory { directory ->
        val store = ProtocolLearningHistory(directory)
        val generation = store.load(field).generation
        coroutineScope {
            val first = async { store.append(field, generation, turn("first", oldIndex)) }
            val second = async { store.append(field, generation, turn("second", newIndex)) }
            assertNotNull(first.await())
            assertNotNull(second.await())
        }
        assertEquals(setOf("first", "second"), store.load(field).turns.map { it.turn.id }.toSet())
        val cleared = store.clear(field)
        assertTrue(cleared.turns.isEmpty())
        assertNull(store.append(field, generation, turn("late", oldIndex)))
        assertTrue(ProtocolLearningHistory(directory).load(field).turns.isEmpty())
        assertNotNull(store.append(field, cleared.generation, turn("fresh", newIndex)))
        assertEquals("fresh", store.load(field).turns.single().turn.id)
    }

    private fun turn(id: String, index: ReferenceIndexIdentity): ProtocolLearningTurn {
        val edition = LearningEdition(index, "Protocol edition", index.editionId)
        val citation = DocumentCitation("S1", index, "chapter-3", "3", "Window", "window", "c".repeat(64), "d".repeat(64))
        return ProtocolLearningTurn(id, "e".repeat(64), "What is the window?", edition, "fixture", "en",
            AgentPrivacyMode.RedactedMetadata, 1, null, LearningSourceScope.LocalExcerpts, listOf(citation),
            ValidatedLearningAnswer("Header [ref:S1]", listOf(citation), setOf(LearningCitationWarning.UnknownSource)))
    }

    private fun withDirectory(test: suspend (File) -> Unit) = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val work = Files.createTempDirectory(context.noBackupFilesDir.toPath(), "learning-history-test-").toFile()
        try {
            test(work)
        } finally {
            work.deleteRecursively()
        }
    }
}
