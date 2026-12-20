package com.example.vault;

import com.google.common.hash.Hashing;
import java.nio.charset.StandardCharsets;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import org.apache.commons.codec.digest.DigestUtils;

public class LegacyVault {
  static {
    System.setProperty("https.protocols", "TLSv1,TLSv1.1,TLSv1.2"); // expect: TLS-VERSION
  }

  static void modernProtocols() {
    System.setProperty("jdk.tls.client.protocols", "TLSv1.2,TLSv1.3");
  }

  String passwordDigest(String password) {
    return DigestUtils.md5Hex(password); // expect: MD5
  }

  String tokenDigest(String token) {
    return Hashing.sha1().hashString(token, StandardCharsets.UTF_8).toString(); // expect: SHA1
  }

  Mac legacySigner() throws Exception {
    return Mac.getInstance("HmacMD5"); // expect: MD5
  }

  SecretKeyFactory legacyKeys() throws Exception {
    return SecretKeyFactory.getInstance("DESede"); // expect: DES
  }

  KeyGenerator streamKeys() throws Exception {
    return KeyGenerator.getInstance("RC4"); // expect: RC4
  }

  String receiptDigest(String body) {
    return DigestUtils.sha256Hex(body);
  }

  Mac signer() throws Exception {
    return Mac.getInstance("HmacSHA256");
  }

  SecretKeyFactory passwordKeys() throws Exception {
    return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
  }
}
