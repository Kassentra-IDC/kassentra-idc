package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ShiftTimeTest {
    private val now = 1_800_000_000_000L
    private fun at(hours: Double) = now + (hours * 3_600_000).toLong()

    @Test fun timeIsAddedToTheEndNotToTheClock() {
        // The owner's case: 6 h 49 min left, "+1 h" was refused because an hour from now is earlier than the end.
        val end = now + (6 * 60 + 49) * 60_000L
        val e = ShiftTime.extend(now, end, 60)!!
        assertEquals(end + 3_600_000L, e.until)
        assertEquals(7 * 60 + 49, e.minutes)
        assertFalse(e.capped)
        for (add in listOf(15, 60, 240)) assertTrue(ShiftTime.extend(now, end, add)!!.until > end)
    }

    @Test fun theServerLimitOfTwelveHoursHolds() {
        val e = ShiftTime.extend(now, at(10.0), 240)!!
        assertEquals(at(12.0), e.until)
        assertEquals(720, e.minutes)
        assertTrue(e.capped)
        assertNull("already at the limit", ShiftTime.extend(now, at(12.0), 60))
        assertNull(ShiftTime.extend(now, at(12.0) - 30_000, 15))
    }

    @Test fun nothingToExtend() {
        assertNull("the access is over", ShiftTime.extend(now, now - 1, 60))
        assertNull(ShiftTime.extend(now, at(1.0), 4))
        assertNull(ShiftTime.extend(now, at(1.0), 721))
    }
}
