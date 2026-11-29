package example.flow;

import java.security.MessageDigest;
import javax.crypto.Cipher;

public class KeyWrap {
    byte[] wrap(byte[] key) throws Exception {
        Cipher c = Cipher.getInstance(Algorithms.LEGACY_WRAP); // expect: DES
        return c.doFinal(key);
    }

    static MessageDigest signatureDigest(String name) throws Exception {
        return MessageDigest.getInstance(name); // expect: SHA1
    }

    byte[] signToken(byte[] token) throws Exception {
        return signatureDigest("SHA-1").digest(token);
    }
}
