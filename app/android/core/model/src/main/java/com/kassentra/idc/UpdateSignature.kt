package com.kassentra.idc

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Base64
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer

object UpdateSignature {
    // docs/public/allowed_signers, principal kassentra-idc
    private const val KEY = "AAAAC3NzaC1lZDI1NTE5AAAAILhtExZiiIaNmxrjYNlqxQY0OkIdpy/lchv7BV2bbIs6"
    private val magic = "SSHSIG".toByteArray()

    private fun ByteBuffer.field(): ByteArray {
        val size = int
        require(size in 0..remaining())
        return ByteArray(size).also { get(it) }
    }

    fun verify(data: ByteArray, header: String?): Boolean = verify(data, header, KEY)

    internal fun verify(data: ByteArray, header: String?, key: String): Boolean = try {
        require(header != null && header.length in 1..4096)
        val decoder = Base64.getDecoder()
        val lines = decoder.decode(header).toString(Charsets.US_ASCII).trimEnd('\r', '\n').lines()
        require(lines.first() == "-----BEGIN SSH SIGNATURE-----" && lines.last() == "-----END SSH SIGNATURE-----")
        val packet = ByteBuffer.wrap(decoder.decode(lines.drop(1).dropLast(1).joinToString("")))
        require(ByteArray(magic.size).also { packet.get(it) }.contentEquals(magic) && packet.int == 1)
        val blob = decoder.decode(key)
        require(packet.field().contentEquals(blob))
        val publicKey = ByteBuffer.wrap(blob)
        val algorithm = "ssh-ed25519".toByteArray()
        require(publicKey.field().contentEquals(algorithm))
        val raw = publicKey.field()
        require(raw.size == 32 && !publicKey.hasRemaining())
        val namespace = packet.field()
        val reserved = packet.field()
        require(namespace.contentEquals("file".toByteArray()) && reserved.isEmpty())
        val hash = packet.field()
        val digest = when (hash.toString(Charsets.US_ASCII)) {
            "sha512" -> "SHA-512"
            "sha256" -> "SHA-256"
            else -> error("Unknown SSHSIG digest")
        }
        val signature = ByteBuffer.wrap(packet.field())
        require(!packet.hasRemaining() && signature.field().contentEquals(algorithm))
        val bytes = signature.field()
        require(bytes.size == 64 && !signature.hasRemaining())

        val signed = ByteArrayOutputStream()
        DataOutputStream(signed).use { out ->
            out.write(magic)
            for (field in listOf(namespace, reserved, hash, MessageDigest.getInstance(digest).digest(data))) {
                out.writeInt(field.size)
                out.write(field)
            }
        }
        Ed25519Signer().run {
            init(false, Ed25519PublicKeyParameters(raw, 0))
            update(signed.toByteArray(), 0, signed.size())
            verifySignature(bytes)
        }
    } catch (_: Exception) {
        false
    }
}
