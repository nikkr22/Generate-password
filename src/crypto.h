#pragma once
#include <string>
#include <vector>
#include <cstdint>

namespace pwm {

// Simple authenticated encryption for the vault file.
// AES-256-GCM + key derivation via PBKDF2-HMAC-SHA256 (high iteration count).
// In production prefer Argon2id; PBKDF2 is used here for broader OpenSSL availability
// and clear teaching of KDF principles.

struct CryptoResult {
    std::vector<unsigned char> ciphertext;  // includes nonce + tag + data
    std::vector<unsigned char> salt;
};

std::vector<unsigned char> derive_key(const std::string& master_password,
                                      const std::vector<unsigned char>& salt,
                                      size_t key_len = 32,
                                      int iterations = 600000);

CryptoResult encrypt(const std::string& plaintext, const std::string& master_password);
std::string decrypt(const std::vector<unsigned char>& blob, const std::string& master_password);

}  // namespace pwm