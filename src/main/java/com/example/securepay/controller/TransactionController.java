package com.example.securepay.controller;

import com.example.securepay.model.Merchant;
import com.example.securepay.model.Transaction;
import com.example.securepay.repo.MerchantRepository;
import com.example.securepay.repo.TransactionRepository;
import com.example.securepay.util.AesUtil;
import com.example.securepay.util.HmacUtil;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;

@RestController
@RequestMapping("/api/transactions")
public class TransactionController {

    private final MerchantRepository merchantRepository;
    private final TransactionRepository transactionRepository;
    private final ObjectMapper objectMapper;

    @Autowired
    public TransactionController(MerchantRepository merchantRepository,
                                 TransactionRepository transactionRepository,
                                 ObjectMapper objectMapper) {
        this.merchantRepository = merchantRepository;
        this.transactionRepository = transactionRepository;
        this.objectMapper = objectMapper;
    }

    @PostMapping
    public ResponseEntity<?> createTransaction(@RequestHeader("X-Signature") String xSignature,
                                               @RequestHeader("X-Timestamp") String xTimestamp,
                                               @RequestBody Map<String, Object> request) {
        try {
            // 1. Parse merchantId
            Long merchantId = ((Number) request.get("merchantId")).longValue();
            Optional<Merchant> merchantOptional = merchantRepository.findById(merchantId);

            if (merchantOptional.isEmpty()) {
                return new ResponseEntity<>("Merchant not found", HttpStatus.NOT_FOUND);
            }

            Merchant merchant = merchantOptional.get();

            // 2. Validate timestamp (5 min window)
            long now = Instant.now().toEpochMilli();
            long requestTs = Long.parseLong(xTimestamp);
            if (Math.abs(now - requestTs) > 5 * 60 * 1000) { // 5 minutes tolerance
                return new ResponseEntity<>("Expired request", HttpStatus.UNAUTHORIZED);
            }

            // 3. Verify HMAC
            byte[] message = objectMapper.writeValueAsBytes(request);
            byte[] hmacKey = Base64.getDecoder().decode(merchant.getHmacKeyBase64());

            if (!HmacUtil.hmacSha256Verify(hmacKey, message, xSignature)) {
                return new ResponseEntity<>("Invalid HMAC signature", HttpStatus.UNAUTHORIZED);
            }

            // 4. Decrypt PAN ciphertext
            @SuppressWarnings("unchecked")
            Map<String, String> panDetails = (Map<String, String>) request.get("pan");
            byte[] aesKey = Base64.getDecoder().decode(merchant.getAesKeyBase64());
            byte[] panIv = Base64.getDecoder().decode(panDetails.get("iv"));
            byte[] panCiphertext = Base64.getDecoder().decode(panDetails.get("panCiphertext"));
            byte[] decryptedPanBytes = AesUtil.aesOcbDecrypt(aesKey, panIv, panCiphertext);
            String decryptedPan = new String(decryptedPanBytes, StandardCharsets.UTF_8);

            // 5. Create and save transaction
            Transaction transaction = new Transaction();
            transaction.setMerchant(merchant);
            transaction.setAmount(new BigDecimal(request.get("amount").toString()));
            transaction.setCurrency((String) request.get("currency"));
            transaction.setPanCiphertext(panDetails.get("panCiphertext"));
            transaction.setPanIv(panDetails.get("iv"));
            transaction.setPanLast4(decryptedPan.substring(decryptedPan.length() - 4));
            transaction.setStatus("CREATED");

            Transaction savedTransaction = transactionRepository.save(transaction);

            // 6. Respond
            Map<String, String> response = Map.of(
                    "transactionId", savedTransaction.getId().toString(),
                    "status", savedTransaction.getStatus()
            );

            return new ResponseEntity<>(response, HttpStatus.CREATED);

        } catch (Exception e) {
            return new ResponseEntity<>("Transaction failed: " + e.getMessage(),
                    HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }
}
