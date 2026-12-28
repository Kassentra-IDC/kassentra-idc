package com.kassentra.idc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.MessageDigest

/** C354: the donation addresses must be exactly the author's, with valid checksums, and their QR matrices square. */
class DonateTest {
    @Test fun addressesAreTheAuthors() {
        val want = mapOf(
            "tron" to "TQyzgvuudWgpaBSTs1wQWbvh4dPbNtZUCf",
            "btc" to "bc1qpg54wpr4mu6udmd74gsmapsqte0zcapnwkuu8x",
            "eth" to "0xf7e5957980616df925a4336734Dc4e4486F90586",
            "bnb" to "0xf7e5957980616df925a4336734Dc4e4486F90586",
            "ton" to "UQDl67XEu2zIG0YuMZGaYdDwQsVG8kKUGh3WQDZCHg7TDVup")
        assertEquals(want, Donate.wallets.associate { it.id to it.address })
        assertEquals("kassentra.idc@gmail.com", Donate.EMAIL)
    }

    @Test fun qrMatricesAreSquare() {
        Donate.wallets.forEach { w -> val q = Donate.qrFor(w)!!; assertEquals(q.size * q.size, q.bits.length) }
    }

    @Test fun tronChecksum() {
        val a = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        var n = BigInteger.ZERO
        "TQyzgvuudWgpaBSTs1wQWbvh4dPbNtZUCf".forEach { n = n.multiply(BigInteger.valueOf(58)).add(BigInteger.valueOf(a.indexOf(it).toLong())) }
        val raw = n.toByteArray().let { if (it.size > 25) it.copyOfRange(it.size - 25, it.size) else it }
        assertEquals(0x41, raw[0].toInt() and 0xff)
        val sha = MessageDigest.getInstance("SHA-256")
        val sum = sha.digest(sha.digest(raw.copyOfRange(0, 21))).copyOfRange(0, 4)
        assertTrue(sum.contentEquals(raw.copyOfRange(21, 25)))
    }

    @Test fun bitcoinChecksum() {
        val cs = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
        val addr = "bc1qpg54wpr4mu6udmd74gsmapsqte0zcapnwkuu8x"
        val hrp = addr.substringBefore('1'); val data = addr.substringAfter('1').map { cs.indexOf(it) }
        val g = intArrayOf(0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
        var c = 1
        (hrp.map { it.code shr 5 } + 0 + hrp.map { it.code and 31 } + data).forEach { v ->
            val b = c ushr 25; c = ((c and 0x1ffffff) shl 5) xor v
            for (i in 0..4) if ((b shr i) and 1 == 1) c = c xor g[i]
        }
        assertEquals(1, c)
    }

    @Test fun tonChecksum() {
        val raw = java.util.Base64.getUrlDecoder().decode("UQDl67XEu2zIG0YuMZGaYdDwQsVG8kKUGh3WQDZCHg7TDVup")
        assertEquals(36, raw.size)
        var crc = 0
        for (i in 0 until 34) {
            crc = crc xor ((raw[i].toInt() and 0xff) shl 8)
            repeat(8) { crc = if (crc and 0x8000 != 0) ((crc shl 1) xor 0x1021) and 0xffff else (crc shl 1) and 0xffff }
        }
        assertEquals(crc, ((raw[34].toInt() and 0xff) shl 8) or (raw[35].toInt() and 0xff))
    }
}
