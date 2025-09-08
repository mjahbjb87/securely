package com.example.securepay;

import com.example.securepay.util.AesUtil;
import com.example.securepay.util.HmacUtil;
import com.example.securepay.util.RsaUtil;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.HttpURLConnection;
import java.net.URL;
import java.io.OutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;

public class ClientSimulator {

    private static final ObjectMapper objectMapper = new ObjectMapper();

    // Paths to your PEM files inside src/main/resources
    private static final String CLIENT_PRIVATE_KEY = "keys/client_rsa_private.pem";
    private static final String SERVER_PUBLIC_KEY = "keys/rsa_public.pem";


    public static void main(String[] args) throws Exception {
        long merchantId = 1L; // ensure this merchant exists
        String nonce = Base64.getEncoder().encodeToString("randomNonce123456".getBytes(StandardCharsets.UTF_8));
        long timestamp = Instant.now().toEpochMilli();

        // ---------- STEP 1: Build Key Exchange Request ----------
        Map<String, Object> requestPayload = Map.of(
                "merchantId", merchantId,
                "nonce", nonce,
                "timestamp", timestamp
        );

        byte[] rawMessage = objectMapper.writeValueAsBytes(requestPayload);

        PrivateKey clientPrivateKey = RsaUtil.loadPrivateKey(CLIENT_PRIVATE_KEY);
        PublicKey serverPublicKey = RsaUtil.loadPublicKey(SERVER_PUBLIC_KEY);

        // Sign with client private key
        byte[] signature = RsaUtil.rsaSign(clientPrivateKey, rawMessage);

        // Encrypt with server public key
        byte[] encrypted = RsaUtil.rsaEncryptWithPublic(serverPublicKey, rawMessage);

        Map<String, String> keyExchangeRequest = Map.of(
                "ciphertextBase64", Base64.getEncoder().encodeToString(encrypted),
                "signatureBase64", Base64.getEncoder().encodeToString(signature)
        );

        String keyExchangeResponse = sendPost("http://localhost:8080/api/keys/exchange/request", keyExchangeRequest);
        System.out.println("Raw Key Exchange Response: " + keyExchangeResponse);

        // ---------- STEP 2: Parse Server Response ----------
        Map<String, String> responseMap = objectMapper.readValue(keyExchangeResponse, Map.class);
        byte[] serverCiphertext = Base64.getDecoder().decode(responseMap.get("ciphertextBase64"));
        byte[] serverSignature = Base64.getDecoder().decode(responseMap.get("signatureBase64"));

        // Decrypt with client private key
        byte[] decryptedResponseBytes = RsaUtil.rsaDecryptWithPrivate(clientPrivateKey, serverCiphertext);
        String decryptedResponseJson = new String(decryptedResponseBytes, StandardCharsets.UTF_8);
        System.out.println("Decrypted Key Exchange JSON: " + decryptedResponseJson);

        // Verify server signature
        if (!RsaUtil.rsaVerify(serverPublicKey, decryptedResponseBytes, serverSignature)) {
            throw new SecurityException("Server signature invalid!");
        }

        Map<String, Object> serverPayload = objectMapper.readValue(decryptedResponseJson, Map.class);

// ✅ Update keys to match the server's compact response
        String aesKeyBase64 = (String) serverPayload.get("aes");
        String hmacKeyBase64 = (String) serverPayload.get("hmac");

        byte[] aesKey = Base64.getDecoder().decode(aesKeyBase64);
        byte[] hmacKey = Base64.getDecoder().decode(hmacKeyBase64);

        System.out.println("AES Key: " + aesKeyBase64);
        System.out.println("HMAC Key: " + hmacKeyBase64);

        // ---------- STEP 3: Create Transaction ----------
        String pan = "4111111111111111"; // Test PAN
        byte[] iv = AesUtil.generateIv();
        byte[] panCiphertext = AesUtil.aesOcbEncrypt(aesKey, iv, pan.getBytes(StandardCharsets.UTF_8));

        Map<String, Object> transactionPayload = Map.of(
                "merchantId", merchantId,
                "amount", "100.50",
                "currency", "USD",
                "timestamp", Instant.now().toEpochMilli(),
                "pan", Map.of(
                        "panCiphertext", Base64.getEncoder().encodeToString(panCiphertext),
                        "iv", Base64.getEncoder().encodeToString(iv)
                )
        );

        byte[] message = objectMapper.writeValueAsBytes(transactionPayload);
        String hmac = HmacUtil.hmacSha256Base64(hmacKey, message);

        String transactionResponse = sendPostWithHeaders(
                "http://localhost:8080/api/transactions",
                transactionPayload,
                Map.of(
                        "Content-Type", "application/json",
                        "X-Signature", hmac,
                        "X-Timestamp", String.valueOf(Instant.now().toEpochMilli())
                )
        );

        System.out.println("Transaction Response: " + transactionResponse);
    }

    private static String sendPost(String urlStr, Map<String, ?> json) throws Exception {
        return sendPostWithHeaders(urlStr, json, Map.of("Content-Type", "application/json"));
    }

    private static String sendPostWithHeaders(String urlStr, Map<String, ?> json, Map<String, String> headers) throws Exception {
        URL url = new URL(urlStr);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setRequestMethod("POST");
        conn.setDoOutput(true);

        for (Map.Entry<String, String> entry : headers.entrySet()) {
            conn.setRequestProperty(entry.getKey(), entry.getValue());
        }

        String body = objectMapper.writeValueAsString(json);
        try (OutputStream os = conn.getOutputStream()) {
            os.write(body.getBytes(StandardCharsets.UTF_8));
        }

        try (InputStream is = conn.getInputStream()) {
            return new String(is.readAllBytes(), StandardCharsets.UTF_8);
        }
    }
}
