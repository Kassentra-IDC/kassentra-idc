package com.kassentra.idc

/** C413: times of an open access. "+1 h" is added to its end, not to the clock; the server allows 12 hours from now at most. */
object ShiftTime {
    const val MAX_MS = 12 * 3_600_000L

    data class Extension(val until: Long, val minutes: Int, val capped: Boolean)

    /** What extending by [addMinutes] gives: the new end and the length from now that the server wants. Null: nothing to add. */
    fun extend(now: Long, end: Long, addMinutes: Int): Extension? {
        if (addMinutes !in 5..720 || end <= now) return null
        val wanted = end + addMinutes * 60_000L
        val until = minOf(wanted, now + MAX_MS)
        val minutes = ((until - now + 30_000L) / 60_000L).toInt().coerceIn(5, 720)
        // Less than a minute more than now is no extension: the access already reaches the limit.
        return if (until - end < 60_000L || now + minutes * 60_000L <= end) null else Extension(until, minutes, until < wanted)
    }
}
