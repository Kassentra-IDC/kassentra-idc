package com.kassentra.idc

import com.kassentra.idc.core.design.R

/**
 * The size of a file in the language of the interface: the unit is a resource, the number is written the way the
 * language writes it. The same text is used in the file list, in the editor and in the errors of the SSH layer.
 */
fun formatSize(v: Long): String {
    val units = intArrayOf(R.string.file_size_b, R.string.file_size_kb, R.string.file_size_mb, R.string.file_size_gb, R.string.file_size_tb)
    var x = v.toDouble()
    var i = 0
    while (x >= 1024 && i < units.lastIndex) { x /= 1024; i++ }
    if (i == 0) return L10n.str(units[0], v)
    val num = String.format(L10n.current().locale, if (x < 10) "%.1f" else "%.0f", x)
    return L10n.str(units[i], num)
}
