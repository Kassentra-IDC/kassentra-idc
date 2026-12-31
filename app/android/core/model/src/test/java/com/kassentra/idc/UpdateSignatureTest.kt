package com.kassentra.idc

import org.junit.Assert.*
import org.junit.Test

class UpdateSignatureTest {
    private val key = "AAAAC3NzaC1lZDI1NTE5AAAAIAnx+RfD8nH5nq4u4Z20bIcOrBoWLUzn6YXRcNbQmuqT"
    private val signature = "LS0tLS1CRUdJTiBTU0ggU0lHTkFUVVJFLS0tLS0KVTFOSVUwbEhBQUFBQVFBQUFETUFBQUFMYzNOb0xXVmtNalUxTVRrQUFBQWdDZkg1RjhQeWNmbWVyaTdobmJSc2h3NnNHaApZdFRPZnBoZEZ3MXRDYTZwTUFBQUFFWm1sc1pRQUFBQUFBQUFBR2MyaGhOVEV5QUFBQVV3QUFBQXR6YzJndFpXUXlOVFV4Ck9RQUFBRUFJYWlzODQwWjVYWmpRMzIwWkh4emtFOVQ1UjVmY3B0aDBBbGlHbkJlTmpxc1hwT3VUcGlrZlRRSStyWTVzSWkKakI2TkFBeFVmWUx0L1ZhYXVwemF3RAotLS0tLUVORCBTU0ggU0lHTkFUVVJFLS0tLS0K"
    private val otherNamespace = "LS0tLS1CRUdJTiBTU0ggU0lHTkFUVVJFLS0tLS0KVTFOSVUwbEhBQUFBQVFBQUFETUFBQUFMYzNOb0xXVmtNalUxTVRrQUFBQWdDZkg1RjhQeWNmbWVyaTdobmJSc2h3NnNHaApZdFRPZnBoZEZ3MXRDYTZwTUFBQUFGYjNSb1pYSUFBQUFBQUFBQUJuTm9ZVFV4TWdBQUFGTUFBQUFMYzNOb0xXVmtNalUxCk1Ua0FBQUJBSWg5R09GdnFzZDllbitvZGtiYkNwUGVyTm9iNGFxWnFadUcveDYrak0zd1VISVdqaGgxUVlWR093MFVETHcKeHNDUWV5YXkwclB5bFd0dHpUWjhaQkNBPT0KLS0tLS1FTkQgU1NIIFNJR05BVFVSRS0tLS0tCg=="
    private val data = "fixture".toByteArray()

    @Test fun signedFile() = assertTrue(UpdateSignature.verify(data, signature, key))
    @Test fun changedByte() = assertFalse(UpdateSignature.verify("Fixture".toByteArray(), signature, key))
    @Test fun differentSigner() = assertFalse(UpdateSignature.verify(data, signature))
    @Test fun differentNamespace() = assertFalse(UpdateSignature.verify(data, otherNamespace, key))
    @Test fun signatureRequired() {
        for (header in listOf(null, "", "?", signature.dropLast(8)))
            assertFalse(UpdateSignature.verify(data, header, key))
    }
}
