package com.example.layanalyzer.capture.cellular

import java.io.IOException
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import org.junit.Assert.*
import org.junit.Test

class CellularConversionTicketsTest {
    @Test fun workCannotPassTheBarrierBeforeForegroundConfirmation() {
        val tickets = CellularConversionTickets()
        val ticket = tickets.register()
        assertThrows(IOException::class.java) { ticket.awaitForeground(0) }
        tickets.foreground(ticket.id)
        ticket.awaitForeground(0)
        tickets.release(ticket.id)
        assertTrue(tickets.stopIfIdle {})
    }

    @Test fun concurrentAndNestedUsersKeepServiceUntilTheLastClose() {
        val tickets = CellularConversionTickets()
        val outer = tickets.register()
        tickets.foreground(outer.id)
        val inner = tickets.register()
        tickets.foreground(inner.id)
        inner.awaitForeground(0)
        tickets.release(inner.id)
        tickets.release(inner.id) // Duplicate close never decrements another user's count.
        assertFalse(tickets.stopIfIdle { fail("stopped while outer scope was active") })
        outer.awaitForeground(0)
        tickets.release(outer.id)
        assertTrue(tickets.stopIfIdle {})
    }

    @Test fun pendingStartPreventsAnOlderCloseFromStoppingTheService() {
        val tickets = CellularConversionTickets()
        val previous = tickets.register()
        tickets.foreground(previous.id)
        val pending = tickets.register()
        tickets.release(previous.id)
        assertFalse(tickets.stopIfIdle { fail("pending start was ignored") })
        assertThrows(IOException::class.java) { pending.awaitForeground(0) }
        tickets.foreground(pending.id)
        pending.awaitForeground(0)
        tickets.release(pending.id)
        assertTrue(tickets.stopIfIdle {})
    }

    @Test fun timeoutCleanupAndLateStartCannotResurrectAnExpiredTicket() {
        val tickets = CellularConversionTickets()
        val expired = tickets.register()
        assertThrows(IOException::class.java) { expired.awaitForeground(0) }
        tickets.release(expired.id) // acquire() closes the ticket on a wait timeout.
        tickets.foreground(expired.id)
        assertThrows(IOException::class.java) { expired.awaitForeground(0) }
        assertTrue(tickets.stopIfIdle {})
        val next = tickets.register()
        tickets.release(expired.id)
        assertFalse(tickets.stopIfIdle { fail("old cleanup stopped a new operation") })
        tickets.foreground(next.id)
        next.awaitForeground(0)
        tickets.release(next.id)
    }

    @Test fun foregroundFailureIsReportedAndDoesNotReleaseAnotherOperation() {
        val tickets = CellularConversionTickets()
        val active = tickets.register()
        tickets.foreground(active.id)
        val denied = tickets.register()
        val error = IOException("startForeground denied", SecurityException())
        tickets.failed(denied.id, error)
        assertSame(error, assertThrows(IOException::class.java) { denied.awaitForeground(0) })
        tickets.release(denied.id)
        assertFalse(tickets.stopIfIdle { fail("another operation was released") })
        active.awaitForeground(0)
        tickets.release(active.id)
        assertTrue(tickets.stopIfIdle {})
    }

    @Test fun serviceDestructionUnblocksPendingWaiters() {
        val tickets = CellularConversionTickets()
        val first = tickets.register()
        val second = tickets.register()
        val error = IOException("service destroyed")
        tickets.failPending(error)
        assertSame(error, assertThrows(IOException::class.java) { first.awaitForeground(0) })
        assertSame(error, assertThrows(IOException::class.java) { second.awaitForeground(0) })
        assertTrue(tickets.stopIfIdle {})
    }

    @Test fun stopDecisionAndRegistrationCannotInterleave() {
        val tickets = CellularConversionTickets()
        val enteredStop = CountDownLatch(1)
        val registering = CountDownLatch(1)
        val allowStop = CountDownLatch(1)
        val events = Collections.synchronizedList(mutableListOf<String>())
        val stopping = thread {
            tickets.stopIfIdle {
                enteredStop.countDown()
                check(allowStop.await(5, TimeUnit.SECONDS))
                events += "stopped"
            }
        }
        try {
            assertTrue(enteredStop.await(5, TimeUnit.SECONDS))
            val starting = thread {
                registering.countDown()
                val ticket = tickets.register()
                events += "registered"
                tickets.release(ticket.id)
            }
            assertTrue(registering.await(5, TimeUnit.SECONDS))
            allowStop.countDown()
            starting.join(5000)
            assertFalse(starting.isAlive)
        } finally {
            allowStop.countDown()
            stopping.join(5000)
        }
        assertFalse(stopping.isAlive)
        assertEquals(listOf("stopped", "registered"), events)
    }
}
