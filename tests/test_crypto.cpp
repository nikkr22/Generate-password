#include "crypto.h"
#include "secure_memory.h"
#include <iostream>
#include <cassert>
#include <string>

using namespace pwm;

int main() {
    std::cout << "[TEST] Crypto (AES-256-GCM + PBKDF2)\n";

    const std::string master = "correct horse battery staple";
    const std::string secret = "This is a secret message that must stay confidential!";

    // Encrypt
    auto enc = encrypt(secret, master);
    assert(!enc.salt.empty());
    assert(!enc.ciphertext.empty());
    std::cout << "  encrypt: OK (salt=" << enc.salt.size()
              << " ct=" << enc.ciphertext.size() << ")\n";

    // Build full blob as vault does: salt || ciphertext
    std::vector<unsigned char> blob = enc.salt;
    blob.insert(blob.end(), enc.ciphertext.begin(), enc.ciphertext.end());

    // Decrypt with correct password
    std::string plain = decrypt(blob, master);
    assert(plain == secret);
    std::cout << "  decrypt correct key: OK\n";

    // Wrong password must fail
    bool failed = false;
    try {
        decrypt(blob, "wrong password");
    } catch (const std::exception&) {
        failed = true;
    }
    if (!failed) {
        std::cerr << "Wrong password was accepted!\n";
        return 1;
    }
    std::cout << "  wrong password rejected (auth tag): OK\n";

    // Tamper with ciphertext
    if (blob.size() > 40) {
        blob[40] ^= 0x01;
        failed = false;
        try {
            decrypt(blob, master);
        } catch (const std::exception&) {
            failed = true;
        }
        if (!failed) {
            std::cerr << "Tampered data was accepted!\n";
            return 1;
        }
        std::cout << "  tampered data rejected: OK\n";
    }

    std::cout << "[TEST] All crypto tests passed\n";
    return 0;
}