#pragma once
#include <string>
#include <vector>

namespace pwm {

struct GeneratorConfig {
    size_t length = 20;
    bool use_lower = true;
    bool use_upper = true;
    bool use_digits = true;
    bool use_symbols = true;
    bool require_all_classes = true;  // ensure at least one of each enabled class
};

// Cryptographically secure password generator.
// Uses OpenSSL RAND_bytes (backed by system CSPRNG /dev/urandom on Linux).
// Reasons for this design are documented in docs/ rationales.md and README.
std::string generate_password(const GeneratorConfig& cfg = GeneratorConfig{});

// Estimate entropy in bits (approximate, assuming uniform independent chars)
double estimate_entropy_bits(const GeneratorConfig& cfg);

}  // namespace pwm