#include "password_generator.h"
#include "secure_memory.h"

#include <openssl/rand.h>
#include <stdexcept>
#include <cmath>
#include <algorithm>
#include <cstring>

namespace pwm {

namespace {

const char LOWER[] = "abcdefghijklmnopqrstuvwxyz";
const char UPPER[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const char DIGITS[] = "0123456789";
// Avoid ambiguous / problematic symbols in some contexts; still high entropy
const char SYMBOLS[] = "!@#$%^&*()-_=+[]{}|;:,.<>?";

size_t charset_size(const GeneratorConfig& cfg) {
    size_t n = 0;
    if (cfg.use_lower) n += sizeof(LOWER) - 1;
    if (cfg.use_upper) n += sizeof(UPPER) - 1;
    if (cfg.use_digits) n += sizeof(DIGITS) - 1;
    if (cfg.use_symbols) n += sizeof(SYMBOLS) - 1;
    return n;
}

std::string build_alphabet(const GeneratorConfig& cfg) {
    std::string alpha;
    if (cfg.use_lower) alpha += LOWER;
    if (cfg.use_upper) alpha += UPPER;
    if (cfg.use_digits) alpha += DIGITS;
    if (cfg.use_symbols) alpha += SYMBOLS;
    if (alpha.empty()) {
        throw std::invalid_argument("At least one character class must be enabled");
    }
    return alpha;
}

// Cryptographically secure random index in [0, max)
size_t secure_index(size_t max) {
    if (max == 0) throw std::invalid_argument("max == 0");
    // Rejection sampling to avoid modulo bias
    unsigned char buf[8];
    uint64_t limit = (UINT64_MAX / max) * max;
    uint64_t val;
    do {
        if (RAND_bytes(buf, sizeof(buf)) != 1) {
            throw std::runtime_error("RAND_bytes failed (CSPRNG unavailable)");
        }
        val = 0;
        for (size_t i = 0; i < sizeof(buf); ++i) {
            val = (val << 8) | buf[i];
        }
    } while (val >= limit);
    return static_cast<size_t>(val % max);
}

bool has_class(const std::string& pwd, const char* cls) {
    for (char c : pwd) {
        if (std::strchr(cls, c)) return true;
    }
    return false;
}

}  // namespace

std::string generate_password(const GeneratorConfig& cfg) {
    if (cfg.length < 8 || cfg.length > 256) {
        throw std::invalid_argument("Password length must be in [8, 256]");
    }

    std::string alphabet = build_alphabet(cfg);
    const size_t alpha_len = alphabet.size();

    // Generate until policy is satisfied (usually 1 try)
    for (int attempt = 0; attempt < 100; ++attempt) {
        std::string password;
        password.reserve(cfg.length);

        for (size_t i = 0; i < cfg.length; ++i) {
            size_t idx = secure_index(alpha_len);
            password.push_back(alphabet[idx]);
        }

        if (!cfg.require_all_classes) {
            return password;
        }

        bool ok = true;
        if (cfg.use_lower && !has_class(password, LOWER)) ok = false;
        if (cfg.use_upper && !has_class(password, UPPER)) ok = false;
        if (cfg.use_digits && !has_class(password, DIGITS)) ok = false;
        if (cfg.use_symbols && !has_class(password, SYMBOLS)) ok = false;

        if (ok) {
            return password;
        }
        // else regenerate (password is local, will be destroyed)
    }
    throw std::runtime_error("Failed to generate password meeting class requirements");
}

double estimate_entropy_bits(const GeneratorConfig& cfg) {
    size_t C = charset_size(cfg);
    if (C == 0) return 0.0;
    // H ≈ L * log2(C)  (slight overestimate if require_all_classes, but close for L>=16)
    return static_cast<double>(cfg.length) * std::log2(static_cast<double>(C));
}

}  // namespace pwm