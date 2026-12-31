package com.kassentra.idc

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters

/** Seals small secrets with a non-exportable AES-256-GCM key in Android Keystore. */
object Vault {
    private const val ALIAS = "nova_vault"
    private const val AUTH_ALIAS = "idc_ssh_authenticated"
    @Synchronized private fun key(auth: Boolean): SecretKey {
        val alias = if (auth) AUTH_ALIAS else ALIAS
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).apply {
                if (auth) {
                    setUserAuthenticationRequired(true)
                    if (android.os.Build.VERSION.SDK_INT >= 30) {
                        setUserAuthenticationParameters(300, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
                    } else {
                        @Suppress("DEPRECATION")
                        setUserAuthenticationValidityDurationSeconds(300)
                    }
                }
            }.build())
        return gen.generateKey()
    }
    fun seal(plain: ByteArray, auth: Boolean = false): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(Cipher.ENCRYPT_MODE, key(auth))
        return c.iv + c.doFinal(plain)
    }
    fun open(sealed: ByteArray, auth: Boolean = false): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key(auth), GCMParameterSpec(128, sealed, 0, 12))
        return c.doFinal(sealed, 12, sealed.size - 12)
    }
}

/** The app's own Ed25519 key: created on first use, private part sealed by [Vault], never logged. */
object AppKey {
    private fun ByteArrayOutputStream.u32(v: Int) { write(v ushr 24); write(v ushr 16); write(v ushr 8); write(v) }
    private fun ByteArrayOutputStream.str(b: ByteArray) { u32(b.size); write(b) }
    private fun blob(build: ByteArrayOutputStream.() -> Unit) = ByteArrayOutputStream().apply(build).toByteArray()
    const val COMMENT = "kassentra-idc@android"

    /** New Ed25519 key: OpenSSH private PEM and the public line. */
    fun newEd25519(comment: String = COMMENT): Pair<String, String> {
        val kp = Ed25519KeyPairGenerator().apply { init(Ed25519KeyGenerationParameters(SecureRandom())) }.generateKeyPair()
        val seed = (kp.private as Ed25519PrivateKeyParameters).encoded
        val pub = (kp.public as Ed25519PublicKeyParameters).encoded
        val type = "ssh-ed25519".toByteArray()
        val pubBlob = blob { str(type); str(pub) }
        val check = SecureRandom().nextInt()
        val privSection = blob {
            u32(check); u32(check); str(type); str(pub); str(seed + pub); str(comment.toByteArray())
            var pad = 1
            while (size() % 8 != 0) write(pad++)
        }
        val body = blob {
            write("openssh-key-v1".toByteArray()); write(0)
            str("none".toByteArray()); str("none".toByteArray()); str(ByteArray(0)); u32(1)
            str(pubBlob); str(privSection)
        }
        seed.fill(0)
        val pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
            Base64.getMimeEncoder(70, "\n".toByteArray()).encodeToString(body) + "\n-----END OPENSSH PRIVATE KEY-----\n"
        return pem to ("ssh-ed25519 " + Base64.getEncoder().encodeToString(pubBlob) + " $comment")
    }
}
