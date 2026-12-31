package com.kassentra.idc

fun visibleText(text: String): String = buildString {
    var i = 0
    while (i < text.length) {
        val cp = text.codePointAt(i)
        i += Character.charCount(cp)
        val type = Character.getType(cp)
        if (cp != 10 && cp != 9 && (type == Character.CONTROL.toInt() || type == Character.FORMAT.toInt())) {
            append("⟦U+").append(cp.toString(16).uppercase().padStart(4, '0')).append("⟧")
        } else appendCodePoint(cp)
    }
}

fun needsReview(text: String) = text.codePointCount(0, text.length) > 1200
fun reviewAtEnd(value: Int, max: Int) = max != Int.MAX_VALUE && value == max

fun matchesNavigation(expected: String?, supplied: String?) = !expected.isNullOrEmpty() && expected == supplied

data class MachineProblem(val device: String, val name: String, val time: Long, val text: String) {
    fun lines(format: (Long) -> String) = listOf(name, format(time), text)
    fun canRepair(ids: List<String>) = device.isNotBlank() && device in ids
}
