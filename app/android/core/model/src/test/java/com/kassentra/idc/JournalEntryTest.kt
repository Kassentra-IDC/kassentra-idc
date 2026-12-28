package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class JournalEntryTest {
    @Test fun parsesAndSkipsBroken() {
        val r = JournalEntry.parse("""{"entries":[{"created":1700000000000,"op":"idc_run","summary":"ls","client":"Claude","result":"done"},
            {"created":0,"op":"x"},{"op":""},{"created":5,"op":"idc_file_read","summary":"a.txt","result":"no_result"}]}""")
        assertEquals(2, r.size)
        assertEquals(1700000000000L, r[0].created)
        assertEquals("Claude", r[0].client)
        assertNull(r[1].client)
        assertEquals("no_result", r[1].result)
        assertEquals(0, JournalEntry.parse("{}").size)
        assertEquals(0, JournalEntry.parse("not json").size)
    }
}
