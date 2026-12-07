#include "password_generator.h"
#include <iostream>
#include <cassert>
#include <set>
#include <cctype>

using namespace pwm;

int main() {
    std::cout << "[TEST] Password generator\n";

    // 1. Basic generation
    GeneratorConfig cfg;
    cfg.length = 20;
    std::string p1 = generate_password(cfg);
    assert(p1.size() == 20);
    std::cout << "  gen length 20: OK (" << p1.substr(0, 4) << "...)\n";

    // 2. Entropy estimate
    double ent = estimate_entropy_bits(cfg);
    assert(ent > 100.0);  // ~131 bits expected for full charset
    std::cout << "  entropy ~" << static_cast<int>(ent) << " bits: OK\n";

    // 3. All classes present when required
    bool has_lower = false, has_upper = false, has_digit = false, has_sym = false;
    for (char c : p1) {
        if (std::islower(static_cast<unsigned char>(c))) has_lower = true;
        else if (std::isupper(static_cast<unsigned char>(c))) has_upper = true;
        else if (std::isdigit(static_cast<unsigned char>(c))) has_digit = true;
        else has_sym = true;
    }
    if (!(has_lower && has_upper && has_digit && has_sym)) {
        std::cerr << "Missing character class\n";
        return 1;
    }
    std::cout << "  all character classes present: OK\n";

    // 4. Different passwords (very high probability)
    std::string p2 = generate_password(cfg);
    assert(p1 != p2);
    std::cout << "  uniqueness (sample): OK\n";

    // 5. Restricted charset
    GeneratorConfig only_digits;
    only_digits.length = 12;
    only_digits.use_lower = false;
    only_digits.use_upper = false;
    only_digits.use_symbols = false;
    only_digits.use_digits = true;
    only_digits.require_all_classes = false;
    std::string pin = generate_password(only_digits);
    if (pin.size() != 12) return 1;
    for (char c : pin) {
        if (!std::isdigit(static_cast<unsigned char>(c))) return 1;
    }
    std::cout << "  digits-only mode: OK\n";

    // 6. Invalid length
    bool threw = false;
    try {
        GeneratorConfig bad;
        bad.length = 3;
        generate_password(bad);
    } catch (...) {
        threw = true;
    }
    if (!threw) return 1;
    std::cout << "  rejects too short length: OK\n";

    std::cout << "[TEST] All generator tests passed\n";
    return 0;
}