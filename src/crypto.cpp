#include "crypto.h"
#include "secure_memory.h"

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <stdexcept>
#include <cstring>

namespace pwm {

namespace {

constexpr size_t SALT_LEN = 16;
constexpr size_t NONCE_LEN = 12;   // GCM recommended
constexpr size_t TAG_LEN = 16;
constexpr size_t KEY_LEN = 32;     // AES-256

void check_openssl(int ok, const char* what) {
    if (ok != 1) {
        throw std::runtime_error(std::string("OpenSSL error in ") + what);
    }
}

}  // namespace

std::vector<unsigned char> derive_key(const std::string& master_password,
                                      const std::vector<unsigned char>& salt,
                                      size_t key_len,
                                      int iterations) {
    if (salt.size() < 8) {
        throw std::invalid_argument("Salt too short");
    }
    std::vector<unsigned char> key(key_len);

    int rc = PKCS5_PBKDF2_HMAC(
        master_password.c_str(),
        static_cast<int>(master_password.size()),
        salt.data(),
        static_cast<int>(salt.size()),
        iterations,
        EVP_sha256(),
        static_cast<int>(key_len),
        key.data());

    check_openssl(rc, "PBKDF2");
    return key;
}

CryptoResult encrypt(const std::string& plaintext, const std::string& master_password) {
    CryptoResult out;
    out.salt.resize(SALT_LEN);
    if (RAND_bytes(out.salt.data(), SALT_LEN) != 1) {
        throw std::runtime_error("Failed to generate salt");
    }

    auto key = derive_key(master_password, out.salt, KEY_LEN);

    std::vector<unsigned char> nonce(NONCE_LEN);
    if (RAND_bytes(nonce.data(), NONCE_LEN) != 1) {
        secure::secure_zero(key);
        throw std::runtime_error("Failed to generate nonce");
    }

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        secure::secure_zero(key);
        throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    }

    try {
        check_openssl(EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr), "EncryptInit");
        check_openssl(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, NONCE_LEN, nullptr), "SET_IVLEN");
        check_openssl(EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()), "EncryptInit key/iv");

        std::vector<unsigned char> ciphertext(plaintext.size() + TAG_LEN);
        int len = 0;
        int ciphertext_len = 0;

        check_openssl(EVP_EncryptUpdate(ctx, ciphertext.data(), &len,
                                        reinterpret_cast<const unsigned char*>(plaintext.data()),
                                        static_cast<int>(plaintext.size())), "EncryptUpdate");
        ciphertext_len = len;

        check_openssl(EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &len), "EncryptFinal");
        ciphertext_len += len;

        unsigned char tag[TAG_LEN];
        check_openssl(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag), "GET_TAG");

        // Layout: nonce || tag || ciphertext
        out.ciphertext.reserve(NONCE_LEN + TAG_LEN + ciphertext_len);
        out.ciphertext.insert(out.ciphertext.end(), nonce.begin(), nonce.end());
        out.ciphertext.insert(out.ciphertext.end(), tag, tag + TAG_LEN);
        out.ciphertext.insert(out.ciphertext.end(), ciphertext.begin(), ciphertext.begin() + ciphertext_len);

    } catch (...) {
        EVP_CIPHER_CTX_free(ctx);
        secure::secure_zero(key);
        throw;
    }

    EVP_CIPHER_CTX_free(ctx);
    secure::secure_zero(key);
    return out;
}

std::string decrypt(const std::vector<unsigned char>& blob, const std::string& master_password) {
    // blob expected layout from encrypt, but we also store salt separately in vault format
    // For simplicity this function expects: salt(16) || nonce(12) || tag(16) || ciphertext
    if (blob.size() < SALT_LEN + NONCE_LEN + TAG_LEN + 1) {
        throw std::runtime_error("Ciphertext too short");
    }

    std::vector<unsigned char> salt(blob.begin(), blob.begin() + SALT_LEN);
    std::vector<unsigned char> nonce(blob.begin() + SALT_LEN, blob.begin() + SALT_LEN + NONCE_LEN);
    std::vector<unsigned char> tag(blob.begin() + SALT_LEN + NONCE_LEN,
                                   blob.begin() + SALT_LEN + NONCE_LEN + TAG_LEN);
    std::vector<unsigned char> ciphertext(blob.begin() + SALT_LEN + NONCE_LEN + TAG_LEN, blob.end());

    auto key = derive_key(master_password, salt, KEY_LEN);

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        secure::secure_zero(key);
        throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    }

    std::string plaintext;
    try {
        check_openssl(EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr), "DecryptInit");
        check_openssl(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, NONCE_LEN, nullptr), "SET_IVLEN");
        check_openssl(EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()), "DecryptInit key/iv");

        std::vector<unsigned char> outbuf(ciphertext.size());
        int len = 0;
        int plaintext_len = 0;

        check_openssl(EVP_DecryptUpdate(ctx, outbuf.data(), &len, ciphertext.data(),
                                        static_cast<int>(ciphertext.size())), "DecryptUpdate");
        plaintext_len = len;

        check_openssl(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, tag.data()), "SET_TAG");

        int ret = EVP_DecryptFinal_ex(ctx, outbuf.data() + len, &len);
        if (ret != 1) {
            throw std::runtime_error("Authentication failed (wrong master password or corrupted data)");
        }
        plaintext_len += len;

        plaintext.assign(reinterpret_cast<char*>(outbuf.data()), plaintext_len);
        secure::secure_zero(outbuf);

    } catch (...) {
        EVP_CIPHER_CTX_free(ctx);
        secure::secure_zero(key);
        throw;
    }

    EVP_CIPHER_CTX_free(ctx);
    secure::secure_zero(key);
    return plaintext;
}

}  // namespace pwm