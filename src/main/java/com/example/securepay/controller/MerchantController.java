package com.example.securepay.controller;

import com.example.securepay.model.Merchant;
import com.example.securepay.repo.MerchantRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/merchants")
public class MerchantController {

    private final MerchantRepository merchantRepository;

    @Autowired
    public MerchantController(MerchantRepository merchantRepository) {
        this.merchantRepository = merchantRepository;
    }

    @PostMapping
    public ResponseEntity<Merchant> createMerchant(@RequestBody Map<String, String> request) {
        String name = request.get("name");
        String email = request.get("email");

        if (name == null || email == null) {
            return new ResponseEntity<>(HttpStatus.BAD_REQUEST);
        }

        Merchant merchant = new Merchant();
        merchant.setName(name);
        merchant.setEmail(email);

        Merchant savedMerchant = merchantRepository.save(merchant);

        return new ResponseEntity<>(savedMerchant, HttpStatus.CREATED);
    }
}