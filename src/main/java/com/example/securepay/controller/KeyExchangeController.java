package com.example.securepay.controller;

import com.example.securepay.repo.MerchantRepository;
import com.example.securepay.util.AesUtil;
import com.example.securepay.util.HmacUtil;
import com.example.securepay.util.RsaUtil;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;
import java.util.Map;
import java.time.Instant;

@RestController
@RequestMapping("/api/keys")
public class KeyExchangeController {

    private final MerchantRepository merchantRepository;
    private final ObjectMapper objectMapper;

    @Value("${keys.server.private}")
    private String serverPrivateKeyPath;

    @Value("${keys.client.public}")
    private String clientPublicKeyPath;

    public KeyExchangeController(MerchantRepository merchantRepository, ObjectMapper objectMapper) {
        this.merchantRepository = merchantRepository;
        this.objectMapper = objectMapper;
    }

    @PostMapping("/exchange/request")
    public ResponseEntity<?> requestKeys(@RequestBody Map<String, String> request) {
        try {
            // 1. Load keys
            PublicKey clientPublicKey = RsaUtil.loadPublicKey(clientPublicKeyPath);
            PrivateKey serverPrivateKey = RsaUtil.loadPrivateKey(serverPrivateKeyPath);

            // 2. Extract and verify data
            String ciphertextBase64 = request.get("ciphertextBase64");
            String signatureBase64 = request.get("signatureBase64");

            // 3. Verify signature first
            byte[] rawMessage = RsaUtil.rsaDecryptWithPrivate(serverPrivateKey, Base64.getDecoder().decode(ciphertextBase64));
            byte[] signature = Base64.getDecoder().decode(signatureBase64);

            if (!RsaUtil.rsaVerify(clientPublicKey, rawMessage, signature)) {
                return new ResponseEntity<>("Invalid signature", HttpStatus.UNAUTHORIZED);
            }

            String decryptedJson = new String(rawMessage, StandardCharsets.UTF_8);
            Map<String, Object> payload = objectMapper.readValue(decryptedJson, Map.class);
            Long merchantId = ((Number) payload.get("merchantId")).longValue();
            String nonce = (String) payload.get("nonce");

            // 5. Generate and store keys
            byte[] aesKey = AesUtil.generateKey();
            byte[] hmacKey = HmacUtil.generateKey();

            merchantRepository.findById(merchantId).ifPresent(merchant -> {
                merchant.setAesKeyBase64(Base64.getEncoder().encodeToString(aesKey));
                merchant.setHmacKeyBase64(Base64.getEncoder().encodeToString(hmacKey));
                merchantRepository.save(merchant);
            });

            // 6. Prepare response payload

            // ✅ Use a highly compact payload with short keys to guarantee it fits.
            Map<String, Object> responsePayload = Map.of(
                    "mId", merchantId,
                    "aes", Base64.getEncoder().encodeToString(aesKey),
                    "hmac", Base64.getEncoder().encodeToString(hmacKey),
                    "iat", Instant.now().toEpochMilli(),
                    "non", nonce
            );

            byte[] responseJsonBytes = objectMapper.writeValueAsBytes(responsePayload);

            // 7. Sign and encrypt response
            byte[] responseSignature = RsaUtil.rsaSign(serverPrivateKey, responseJsonBytes);
            byte[] encryptedResponse = RsaUtil.rsaEncryptWithPublic(clientPublicKey, responseJsonBytes);

            return ResponseEntity.ok(Map.of(
                    "ciphertextBase64", Base64.getEncoder().encodeToString(encryptedResponse),
                    "signatureBase64", Base64.getEncoder().encodeToString(responseSignature)
            ));

        } catch (Exception e) {
            e.printStackTrace();  // This will show the root cause in your console
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("Error: " + e.getMessage());
        }

    }
}