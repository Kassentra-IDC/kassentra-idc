package com.kassentra.idc.reports

/**
 * The thin bridge between the modules and the Android part of the journal. Modules only ever pass a throwable
 * and a kind; the sink supplies plain device data and stores a whitelisted record.
 */
interface ReportSink {
    fun info(): DeviceInfo
    fun screen(): ReportScreen
    fun record(entry: JournalEntry)
}

object ErrorCapture {
    @Volatile private var sink: ReportSink? = null

    fun install(sink: ReportSink) { this.sink = sink }

    fun currentScreen(): ReportScreen = sink?.screen() ?: ReportScreen.None

    fun info(): DeviceInfo? = sink?.info()

    /** Records a caught error. Never throws; the sink records in the background. */
    fun caught(kind: ReportKind, throwable: Throwable) {
        val s = sink ?: return
        try {
            val entry = ReportEntries.fromThrowable(throwable, kind, s.screen(), s.info(), System.currentTimeMillis())
            s.record(entry)
        } catch (_: Throwable) {
            // A failed record must never break the work of the app.
        }
    }
}
