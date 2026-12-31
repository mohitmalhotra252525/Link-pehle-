package com.linkpehle.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class NotificationTextExtractorTest {

    @Test
    fun returnsNullWhenNothingReadable() {
        assertNull(NotificationTextExtractor.readableText(null, "  ", ""))
    }

    @Test
    fun joinsAndDeduplicatesReadableParts() {
        assertEquals(
            "Ravi\nhello https://a.com",
            NotificationTextExtractor.readableText("Ravi", "hello https://a.com", "hello https://a.com")
        )
    }
}
