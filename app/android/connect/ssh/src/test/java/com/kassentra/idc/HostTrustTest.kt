package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Test

class HostTrustTest {
    private val pin = "SHA256:Q0xFQU5fVEVTVF9QSU5fbm90X2FfcmVhbF9ob3N0X2s"
    @Test fun unknownHostAsksUser() { assertEquals(HostDecision.Unknown, HostTrust.decide(null, pin)); assertEquals(HostDecision.Unknown, HostTrust.decide("", pin)) }
    @Test fun samePinIsTrusted() = assertEquals(HostDecision.Trusted, HostTrust.decide(pin, pin))
    @Test fun changedPinIsBlocked() = assertEquals(HostDecision.Mismatch, HostTrust.decide(pin, "SHA256:AAAA" + pin.substring(11)))
}
