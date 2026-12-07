cmake_minimum_required(VERSION 3.16)
project(secure_password_manager VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Warnings as errors for safety
add_compile_options(-Wall -Wextra -Wpedantic -Werror=return-type)

find_package(OpenSSL REQUIRED)

add_executable(pwm
    src/main.cpp
    src/password_generator.cpp
    src/crypto.cpp
    src/vault.cpp
    src/secure_memory.cpp
)

target_include_directories(pwm PRIVATE src)
target_link_libraries(pwm PRIVATE OpenSSL::Crypto OpenSSL::SSL)

# Optional: AddressSanitizer for vulnerability testing (buffer overflows etc.)
option(ENABLE_ASAN "Enable AddressSanitizer" OFF)
if(ENABLE_ASAN)
    target_compile_options(pwm PRIVATE -fsanitize=address -fno-omit-frame-pointer)
    target_link_options(pwm PRIVATE -fsanitize=address)
endif()

# Simple test runner
enable_testing()
add_executable(test_generator tests/test_generator.cpp src/password_generator.cpp src/secure_memory.cpp)
target_include_directories(test_generator PRIVATE src)
target_link_libraries(test_generator PRIVATE OpenSSL::Crypto)
add_test(NAME generator_tests COMMAND test_generator)

add_executable(test_crypto tests/test_crypto.cpp src/crypto.cpp src/secure_memory.cpp)
target_include_directories(test_crypto PRIVATE src)
target_link_libraries(test_crypto PRIVATE OpenSSL::Crypto)
add_test(NAME crypto_tests COMMAND test_crypto)