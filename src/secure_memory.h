#pragma once
#include <cstddef>
#include <string>
#include <vector>

// Secure memory helpers for system-level safety:
// - mlock to prevent swapping sensitive data to disk
// - explicit zeroing (OPENSSL_cleanse / memset_s style)
// - no fixed-size buffers for secrets

namespace secure {

void secure_zero(void* ptr, size_t len);
void secure_zero(std::string& s);
void secure_zero(std::vector<unsigned char>& v);

// RAII wrapper that locks memory and zeros on destruction
class LockedBuffer {
public:
    explicit LockedBuffer(size_t size);
    ~LockedBuffer();

    LockedBuffer(const LockedBuffer&) = delete;
    LockedBuffer& operator=(const LockedBuffer&) = delete;

    unsigned char* data() { return data_; }
    const unsigned char* data() const { return data_; }
    size_t size() const { return size_; }

private:
    unsigned char* data_;
    size_t size_;
    bool locked_;
};

}  // namespace secure