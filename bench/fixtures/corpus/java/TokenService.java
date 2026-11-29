package com.example.billing;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;

public class TokenService {
    private static final String KEY_ALGORITHM = "RSA";

    public KeyPair rsaPair() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance(KEY_ALGORITHM); // expect: RSA
        gen.initialize(3072);
        return gen.generateKeyPair();
    }

    public KeyPair ecPair() throws Exception {
        return KeyPairGenerator.getInstance("EC").generateKeyPair(); // expect: ECC
    }

    public byte[] sign(KeyPair kp, byte[] data) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA"); // expect: ECC
        s.initSign(kp.getPrivate());
        s.update(data);
        return s.sign();
    }

    public KeyAgreement agree() throws Exception {
        return KeyAgreement.getInstance("ECDH"); // expect: ECC
    }

    public Cipher wrap() throws Exception {
        return Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // expect: RSA
    }

    public Cipher legacy() throws Exception {
        return Cipher.getInstance("DESede/CBC/PKCS5Padding"); // expect: DES
    }

    public Cipher blocks() throws Exception {
        return Cipher.getInstance("AES/ECB/PKCS5Padding"); // expect: ECB
    }

    public Cipher modern() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }

    public byte[] hash(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    public byte[] hashPassword(byte[] password) throws Exception {
        return MessageDigest.getInstance("MD5").digest(password); // expect: MD5
    }

    public byte[] etag(byte[] body) throws Exception {
        return MessageDigest.getInstance("MD5").digest(body);
    }

    public String describe() {
        // DSA and RC4 were removed in 2024.
        return "Keys are RSA today and move to ML-DSA next year.";
    }
}
