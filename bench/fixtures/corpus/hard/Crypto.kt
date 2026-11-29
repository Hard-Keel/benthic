// Written to be hard: Kotlin, BouncyCastle and string building.
package com.example.hard

import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.net.ssl.SSLContext

object Crypto {
    private const val MODE = "/ECB/PKCS5Padding"

    fun ecKeys() = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp384r1")) }.generateKeyPair() // expect: ECC

    fun dsaKeys() = KeyPairGenerator.getInstance("DSA").generateKeyPair() // expect: DSA

    fun dhKeys() = KeyPairGenerator.getInstance("DH").generateKeyPair() // expect: DH

    fun built() = Cipher.getInstance("AES" + MODE) // expect: ECB

    fun rc4() = Cipher.getInstance("RC4") // expect: RC4

    fun oldTls() = SSLContext.getInstance("TLSv1.1") // expect: TLS-VERSION

    fun modernTls() = SSLContext.getInstance("TLSv1.3")

    val rsaDocs = "See the RSA notes in the wiki."
}
