CREATE TABLE IF NOT EXISTS merchants (
                                         id SERIAL PRIMARY KEY,
                                         name VARCHAR(255) NOT NULL,
                                         email VARCHAR(255) UNIQUE NOT NULL,
                                         aes_key_base64 TEXT,
                                         hmac_key_base64 TEXT,
                                         created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS transactions (
                                            id SERIAL PRIMARY KEY,
                                            merchant_id INT NOT NULL REFERENCES merchants (id),
                                            amount NUMERIC(10, 2) NOT NULL,
                                            currency VARCHAR(10) NOT NULL,
                                            pan_ciphertext TEXT NOT NULL,
                                            pan_iv TEXT NOT NULL,
                                            pan_last4 VARCHAR(4) NOT NULL,
                                            status VARCHAR(50) NOT NULL,
                                            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);