package com.kassentra.idc

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

object OwnerKey {
    private const val alias = "idc_owner_key"
    private val store by lazy {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (!ks.containsAlias(alias)) {
            fun generate(strong: Boolean) {
                val generator = KeyPairGenerator.getInstance("EC", "AndroidKeyStore")
                generator.initialize(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256).setIsStrongBoxBacked(strong).build())
                generator.generateKeyPair()
            }
            try { generate(true) } catch (_: StrongBoxUnavailableException) { generate(false) }
        }
        val key = ks.getKey(alias, null) as PrivateKey
        val info = java.security.KeyFactory.getInstance("EC", "AndroidKeyStore")
            .getKeySpec(key, android.security.keystore.KeyInfo::class.java)
        @Suppress("DEPRECATION")
        check(info.isInsideSecureHardware)
        ks
    }
    val der get() = store.getCertificate(alias).publicKey.encoded
    val spki get() = Base64.getEncoder().encodeToString(der).also { check(it.length == 124) }
    fun sign(text: String): String = Signature.getInstance("SHA256withECDSA").run {
        initSign(store.getKey(alias, null) as PrivateKey)
        update(text.toByteArray())
        Base64.getEncoder().encodeToString(sign())
    }
}
