#include "secure_memory.h"

#include <cstring>
#include <stdexcept>

#ifdef __linux__
#include <sys/mman.h>
#include <unistd.h>
#endif

#include <openssl/crypto.h>  // OPENSSL_cleanse

namespace secure {

void secure_zero(void* ptr, size_t len) {
    if (ptr && len > 0) {
        OPENSSL_cleanse(ptr, len);  // resistant to compiler optimization
    }
}

void secure_zero(std::string& s) {
    if (!s.empty()) {
        OPENSSL_cleanse(s.data(), s.size());
        s.clear();
        s.shrink_to_fit();
    }
}

void secure_zero(std::vector<unsigned char>& v) {
    if (!v.empty()) {
        OPENSSL_cleanse(v.data(), v.size());
        v.clear();
        v.shrink_to_fit();
    }
}

LockedBuffer::LockedBuffer(size_t size) : data_(nullptr), size_(size), locked_(false) {
    if (size == 0) {
        throw std::invalid_argument("LockedBuffer size must be > 0");
    }

    // Allocate page-aligned if possible for mlock
#ifdef __linux__
    long page = sysconf(_SC_PAGESIZE);
    size_t alloc = ((size + page - 1) / page) * page;
    data_ = static_cast<unsigned char*>(aligned_alloc(page, alloc));
#else
    data_ = new unsigned char[size];
#endif

    if (!data_) {
        throw std::bad_alloc();
    }

    std::memset(data_, 0, size_);

#ifdef __linux__
    if (mlock(data_, size_) == 0) {
        locked_ = true;
    }
    // If mlock fails (permissions / limit) we still proceed but without lock
#endif
}

LockedBuffer::~LockedBuffer() {
    if (data_) {
        OPENSSL_cleanse(data_, size_);
#ifdef __linux__
        if (locked_) {
            munlock(data_, size_);
        }
        free(data_);  // aligned_alloc
#else
        delete[] data_;
#endif
        data_ = nullptr;
    }
}

}  // namespace secure