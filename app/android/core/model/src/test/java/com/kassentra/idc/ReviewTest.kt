package com.kassentra.idc

import org.junit.Assert.*
import org.junit.Test

class ReviewTest {
    @Test fun commandPresentation() {
        assertEquals("a\n\t⟦U+000D⟧⟦U+202E⟧⟦U+E0001⟧🙂",
            visibleText("a\n\t\r\u202E\uDB40\uDC01🙂"))
        assertEquals("x".repeat(16384), visibleText("x".repeat(16384)))
    }

    @Test fun reviewLength() {
        assertFalse(needsReview("🙂".repeat(1200)))
        assertTrue(needsReview("🙂".repeat(1201)))
    }

    @Test fun reviewRequiresMeasuredEnd() {
        assertFalse(reviewAtEnd(0, Int.MAX_VALUE))
        assertFalse(reviewAtEnd(100, 101))
        assertTrue(reviewAtEnd(101, 101))
        assertTrue(reviewAtEnd(0, 0))
    }

    @Test fun navigationIdentity() {
        assertFalse(matchesNavigation(null, null))
        assertFalse(matchesNavigation("", ""))
        assertFalse(matchesNavigation("one", "two"))
        assertTrue(matchesNavigation("one", "one"))
    }

    @Test fun problemDetails() {
        val issue = MachineProblem("id", "Computer", 123L, "Disk")
        assertEquals(listOf("Computer", "123", "Disk"), issue.lines { it.toString() })
        assertTrue(issue.canRepair(listOf("id")))
        assertFalse(issue.canRepair(listOf("other")))
    }
}
