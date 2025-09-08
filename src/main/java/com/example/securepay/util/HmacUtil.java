package com.example.securepay.util;

import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.util.Base64;

public class HmacUtil {

    private static final String ALGORITHM = "HmacSHA256";
    private static final int KEY_SIZE_BITS = 256;

    // Generates a secure random 256-bit key for HMAC
    public static byte[] generateKey() throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance(ALGORITHM);
        SecureRandom random = new SecureRandom();
        keyGen.init(KEY_SIZE_BITS, random);
        return keyGen.generateKey().getEncoded();
    }

    // Computes HMAC-SHA256 and returns a Base64-encoded string
    public static String hmacSha256Base64(byte[] secret, byte[] message) throws Exception {
        Mac mac = Mac.getInstance(ALGORITHM);
        SecretKeySpec secretKeySpec = new SecretKeySpec(secret, ALGORITHM);
        mac.init(secretKeySpec);
        byte[] hmac = mac.doFinal(message);
        return Base64.getEncoder().encodeToString(hmac);
    }

    // Verifies an HMAC-SHA256 signature
    public static boolean hmacSha256Verify(byte[] secret, byte[] message, String base64Mac) throws Exception {
        String computedHmac = hmacSha256Base64(secret, message);
        return computedHmac.equals(base64Mac);
    }
}