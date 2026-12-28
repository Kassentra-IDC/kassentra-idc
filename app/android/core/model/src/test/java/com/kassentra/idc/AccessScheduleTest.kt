package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.time.LocalDateTime
import java.time.ZoneId

class AccessScheduleTest {
    private val zone = ZoneId.of("Asia/Jerusalem")
    private fun at(y: Int, mo: Int, d: Int, h: Int, mi: Int) = LocalDateTime.of(y, mo, d, h, mi).atZone(zone).toInstant()

    @Test fun weekdaysNineToSix() {
        // Monday..Friday = 31; 2026-12-23 is a Wednesday, 2026-12-26 a Saturday.
        val s = AccessSchedule("o", "d", 31, 9 * 60, 18 * 60)
        assertEquals(420, s.minutesToOpen(at(2026, 12, 23, 11, 0), zone))
        assertNull(s.minutesToOpen(at(2026, 12, 23, 8, 59), zone))
        assertNull(s.minutesToOpen(at(2026, 12, 23, 17, 57), zone))
        assertNull(s.minutesToOpen(at(2026, 12, 26, 11, 0), zone))
    }

    @Test fun overnightAndCap() {
        val s = AccessSchedule("o", "d", 4, 22 * 60, 6 * 60)  // Wednesday 22:00 → Thursday 06:00
        assertEquals(420, s.minutesToOpen(at(2026, 12, 23, 23, 0), zone))
        assertEquals(60, s.minutesToOpen(at(2026, 12, 24, 5, 0), zone))
        assertNull(s.minutesToOpen(at(2026, 12, 24, 23, 0), zone))
        val long = AccessSchedule("o", "d", 127, 0, 23 * 60 + 59)
        assertEquals(720, long.minutesToOpen(at(2026, 12, 23, 0, 30), zone))
    }

    @Test fun encodeAndTime() {
        val s = AccessSchedule("https://x", "dev", 31, 540, 1080, readonly = true)
        assertEquals(s, AccessSchedule.decode(s.encode()))
        assertEquals(570, AccessSchedule.parseTime("9:30"))
        assertNull(AccessSchedule.parseTime("25:00"))
        assertEquals("09:05", AccessSchedule.formatTime(545))
    }
}
