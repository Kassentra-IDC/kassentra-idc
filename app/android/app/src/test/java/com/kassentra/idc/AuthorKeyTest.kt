package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Test

class AuthorKeyTest {
    private val key = "0123456789abcdef0123456789abcdef"

    @Test fun theKeyIsFoundInWhatWasCopied() {
        for (t in listOf(key, " $key\n", "reports-author-key\n$key\nuser@MY-SERVER:~$", key.uppercase(), key.take(20) + "\n" + key.drop(20)))
            assertEquals(key, findAuthorKey(t))
    }

    @Test fun otherTextIsNoKey() {
        for (t in listOf("", "user@MY-SERVER", key.dropLast(1), key + "0")) assertEquals(null, findAuthorKey(t))
    }
}
