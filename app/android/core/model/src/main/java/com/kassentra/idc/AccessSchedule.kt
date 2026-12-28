package com.kassentra.idc

import java.time.DayOfWeek
import java.time.Instant
import java.time.ZoneId
import java.time.ZonedDateTime

/**
 * C325: AI access by a weekly schedule, opened by the app itself (the owner set it in advance).
 * [days] is a bitmask Monday=1 … Sunday=64; minutes are from midnight; end < start means the window runs past midnight.
 */
data class AccessSchedule(
    val origin: String, val device: String, val days: Int, val startMin: Int, val endMin: Int,
    val readonly: Boolean = false,
) {
    init {
        require(days in 1..127 && startMin in 0..1439 && endMin in 0..1439 && startMin != endMin)
    }

    private fun on(d: DayOfWeek) = days and (1 shl (d.value - 1)) != 0

    /** The window that holds [now]: its start (for "opened once per window") and its end, or null. */
    fun window(now: Instant, zone: ZoneId = ZoneId.systemDefault()): Pair<Long, Long>? {
        val t = ZonedDateTime.ofInstant(now, zone)
        // A window may have started today or (past midnight) yesterday.
        for (back in 0L..1L) {
            val day = t.toLocalDate().minusDays(back)
            if (!on(day.dayOfWeek)) continue
            val start = day.atStartOfDay(zone).plusMinutes(startMin.toLong())
            var end = day.atStartOfDay(zone).plusMinutes(endMin.toLong())
            if (!end.isAfter(start)) end = end.plusDays(1)
            if (!t.isBefore(start) && t.isBefore(end)) return start.toInstant().toEpochMilli() to end.toInstant().toEpochMilli()
        }
        return null
    }

    /** Minutes of access to open now (at most the server's limit), or null outside the window or when too short. */
    fun minutesToOpen(now: Instant, zone: ZoneId = ZoneId.systemDefault()): Int? {
        val (_, end) = window(now, zone) ?: return null
        val left = ((end - now.toEpochMilli()) / 60_000L).toInt()
        val max = if (readonly) 43_200 else 720
        return left.coerceAtMost(max).takeIf { it >= 5 }
    }

    fun encode(): String = listOf(origin, device, days, startMin, endMin, if (readonly) 1 else 0).joinToString("\t")

    companion object {
        fun decode(line: String): AccessSchedule? = runCatching {
            val p = line.split('\t')
            AccessSchedule(p[0], p[1], p[2].toInt(), p[3].toInt(), p[4].toInt(), p.getOrNull(5) == "1")
        }.getOrNull()

        /** "HH:MM" to minutes from midnight. */
        fun parseTime(s: String): Int? {
            val m = Regex("""^\s*(\d{1,2})[:.](\d{2})\s*$""").find(s) ?: return null
            val h = m.groupValues[1].toInt(); val mm = m.groupValues[2].toInt()
            return if (h in 0..23 && mm in 0..59) h * 60 + mm else null
        }

        fun formatTime(min: Int): String = "%02d:%02d".format(min / 60, min % 60)
    }
}
