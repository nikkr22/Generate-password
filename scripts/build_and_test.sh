#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "==> Configuring..."
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release

echo "==> Building..."
cmake --build build -j"$(nproc)"

echo "==> Running tests..."
# Some environments mount workdir noexec — run from /tmp
cp build/test_generator /tmp/pwm_test_gen
cp build/test_crypto   /tmp/pwm_test_crypto
chmod +x /tmp/pwm_test_gen /tmp/pwm_test_crypto
/tmp/pwm_test_gen
/tmp/pwm_test_crypto

echo "==> All good. Binary: build/pwm (or copy to /tmp/pwm)"
echo "Run with:  /tmp/pwm   or   ./build/pwm"