package com.kassentra.idc

import com.kassentra.idc.core.design.R
import kotlin.math.roundToInt

/** One line of the machine metrics: the labels stay technical, the numbers are formatted for the language. */
fun Metrics.shortLine(): String {
    val t = temps["k10temp"] ?: temps["coretemp"] ?: temps.values.maxOrNull()
    val ram = if (memTotal > 0) (100 * memUsed / memTotal) else 0
    return if (t == null) str(R.string.term_metrics_cpu_ram, cpu.roundToInt(), ram)
    else str(R.string.term_metrics_cpu_ram_temp, cpu.roundToInt(), ram, t.roundToInt())
}
